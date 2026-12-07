# mfa.py
"""
MFA (TOTP) retrieval through the 1Password CLI, with a one-time-use guard.

AWS accepts each MFA one-time code only once: a second AssumeRole/GetSessionToken
with the same code is rejected with AccessDenied (HTTP 403). Several profiles
can share one MFA device and therefore one 1Password item (for example through a
common `source_profile`), and 1Password returns the same code for the whole
30-second TOTP step. Connecting to two environments within one step, or
retrying immediately after a failure, therefore reused a spent code and failed
with a 403.

`get_mfa_token` now remembers, per 1Password item, the last TOTP step whose code
it handed out. When the current step was already used, it waits for the next
step (at most one step plus a small margin) before fetching a code. The record
lives next to the shared credentials file in `.aws_cluster_connect.mfa-steps`
(mode 0600, never followed through a symlink, updated under an exclusive lock).
It holds only a hash of the item name and a step number: no code, secret,
serial, account or ARN. If the record cannot be used safely, the guard waits for
the next step instead, so a fresh code is still guaranteed for this process.
"""
import hashlib
import json
import logging
import os
import stat
import subprocess
import time
from typing import Optional

from aws_config import credentials_file_path

try:
    import fcntl  # POSIX advisory locking (macOS/Linux)
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None

TOTP_PERIOD_SECONDS = 30
# Wait this long past the step boundary, so 1Password has certainly rolled over.
STEP_MARGIN_SECONDS = 1.0
# Hard ceiling for one wait: one full step plus the margin.
MAX_WAIT_SECONDS = TOTP_PERIOD_SECONDS + STEP_MARGIN_SECONDS
# Records older than this many steps (one day) are dropped on the next write.
_KEEP_STEPS = 2880
_STATE_FILENAME = ".aws_cluster_connect.mfa-steps"
_STATE_VERSION = 1
_MAX_STATE_BYTES = 65536

# Clock and sleep are module attributes so tests can drive them.
_now = time.time
_sleep = time.sleep


def _fetch_totp(service_name: str) -> str:
    """
    Retrieves an MFA token (TOTP) for the specified service using the 1Password CLI.
    Example: op item get AmazonDEV --otp

    Returns an empty string if an error occurs so the caller can fail closed.
    The TOTP value is never logged, and the raw exception (which may carry
    captured command output) is not logged either — only the non-secret service
    name and the exception type are reported.
    """
    try:
        output = subprocess.check_output(
            ['op', 'item', 'get', service_name, '--otp'],
            stderr=subprocess.DEVNULL,
        )
        return output.decode().strip()
    except (subprocess.CalledProcessError, OSError) as exc:
        logging.error(
            "[get_mfa_token] Could not retrieve MFA token for '%s' (%s).",
            service_name, type(exc).__name__,
        )
        return ""


def _item_key(service_name: str) -> str:
    """Non-reversible key for one 1Password item (one TOTP secret)."""
    return hashlib.sha256(("1password-item:" + service_name).encode("utf-8")).hexdigest()[:32]


def _state_directory() -> Optional[str]:
    """Directory of the shared credentials file (honours AWS_SHARED_CREDENTIALS_FILE)."""
    path = credentials_file_path()
    if not path:
        return None
    directory = os.path.dirname(path)
    return directory if os.path.isdir(directory) else None


def _open_state_locked(directory: Optional[str]) -> Optional[int]:
    """Open and exclusively lock the step record; None on any unsafe or failed condition."""
    if fcntl is None or not directory:
        return None
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        return None
    try:
        fd = os.open(os.path.join(directory, _STATE_FILENAME), os.O_CREAT | os.O_RDWR | nofollow, 0o600)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            os.close(fd)
            return None
        if stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None


def _close_state(fd: Optional[int]) -> None:
    if fd is None:
        return
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def _read_steps(fd: int) -> Optional[dict]:
    """The recorded steps, {} for an empty file, None for an unreadable or malformed record."""
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, _MAX_STATE_BYTES + 1)
    except OSError:
        return None
    if not raw:
        return {}
    if len(raw) > _MAX_STATE_BYTES:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    steps = data.get("steps") if isinstance(data, dict) and data.get("version") == _STATE_VERSION else None
    if not isinstance(steps, dict):
        return None
    clean = {}
    for key, value in steps.items():
        if isinstance(key, str) and len(key) == 32 and isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            clean[key] = value
    return clean


def _write_steps(fd: int, steps: dict) -> bool:
    payload = json.dumps({"version": _STATE_VERSION, "steps": steps}, sort_keys=True).encode("utf-8")
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        written = 0
        while written < len(payload):
            written += os.write(fd, payload[written:])
        os.fsync(fd)
        return True
    except OSError:
        return False


def get_mfa_token(service_name: str) -> str:
    """
    Returns a TOTP code for `service_name` (a 1Password item) that this connector has
    not handed out before, or an empty string on failure (the caller fails closed).

    Under an exclusive lock on the step record: if the current 30-second step was
    already used for this item, wait for the next step (at most MAX_WAIT_SECONDS);
    fetch the code; record the step. The lock is held only around wait, fetch and
    record, so concurrent connectors take turns and each gets a fresh code.
    """
    key = _item_key(service_name)
    fd = _open_state_locked(_state_directory())
    try:
        steps = _read_steps(fd) if fd is not None else None
        # A record that opened safely but is malformed is repaired after the conservative wait.
        repair = fd is not None and steps is None
        now = _now()
        step = int(now // TOTP_PERIOD_SECONDS)
        if steps is None:
            wait = (step + 1) * TOTP_PERIOD_SECONDS - now + STEP_MARGIN_SECONDS
            logging.warning(
                "[get_mfa_token] MFA step record unavailable; waiting %.0f s for a fresh one-time code.", wait)
        elif steps.get(key, -1) >= step:
            wait = (steps[key] + 1) * TOTP_PERIOD_SECONDS - now + STEP_MARGIN_SECONDS
            logging.info(
                "[get_mfa_token] The current MFA code for '%s' was already used; waiting %.0f s for a fresh one.",
                service_name, min(wait, MAX_WAIT_SECONDS))
        else:
            wait = 0.0
        if wait > 0:
            _sleep(min(wait, MAX_WAIT_SECONDS))
        before = int(_now() // TOTP_PERIOD_SECONDS)
        token = _fetch_totp(service_name)
        if token and fd is not None:
            # The code belongs to the step at fetch time; record the later of the two
            # step numbers around the fetch so a code fetched at a boundary is never reused.
            used = max(before, int(_now() // TOTP_PERIOD_SECONDS))
            keep = {k: v for k, v in (steps or {}).items() if v >= used - _KEEP_STEPS}
            keep[key] = used
            if repair:
                logging.warning("[get_mfa_token] Replaced a malformed MFA step record.")
            if not _write_steps(fd, keep):
                logging.warning("[get_mfa_token] Could not record the MFA step; the next connect may wait one step.")
        return token
    finally:
        _close_state(fd)
