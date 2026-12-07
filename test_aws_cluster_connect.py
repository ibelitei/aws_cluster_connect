#!/usr/bin/env python3
"""
Hermetic, fake-only regression tests for the AWS/EKS connection CLI.

No test reads real ~/.aws, a real kubeconfig, real credentials, environment
secrets, or calls an external tool/network. Every AWS boundary is mocked; the
AWS SDK (boto3/botocore) is stubbed in sys.modules so the modules import with
only the Python standard library; the credential writer/reader are exercised
against throwaway temporary directories, never the real shared credentials
file.

Run with:  python3 -m unittest test_aws_cluster_connect -v
"""
import configparser
import contextlib
import hashlib
import io
import logging
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
import types
import unittest
from argparse import Namespace
from datetime import datetime, timezone, timedelta
from unittest import mock

# --- Hermetic import shims -------------------------------------------------
_boto3 = types.ModuleType("boto3")
_boto3.Session = lambda *a, **k: None
_boto3.client = lambda *a, **k: None
sys.modules.setdefault("boto3", _boto3)

_botocore = types.ModuleType("botocore")
_botocore_exc = types.ModuleType("botocore.exceptions")


class _BotoCoreError(Exception):
    """Stand-in for botocore.exceptions.BotoCoreError (expected config errors)."""


class _ProfileNotFound(_BotoCoreError):
    pass


class _ClientError(Exception):
    """Stand-in for botocore.exceptions.ClientError(error_response, operation_name).

    Like botocore, the message embeds the service-supplied payload, so tests can prove
    the connector never logs str(exc) or the raw response.
    """

    def __init__(self, error_response, operation_name):
        self.response = error_response
        self.operation_name = operation_name
        super().__init__(f"An error occurred calling {operation_name!r}: {error_response!r}")


_ClientError.__name__ = _ClientError.__qualname__ = "ClientError"  # the real botocore class name
_botocore_exc.BotoCoreError = _BotoCoreError
_botocore_exc.ProfileNotFound = _ProfileNotFound
_botocore_exc.ClientError = _ClientError
_botocore.exceptions = _botocore_exc
sys.modules.setdefault("botocore", _botocore)
sys.modules.setdefault("botocore.exceptions", _botocore_exc)

# botocore.config.Config stand-in: records the kwargs (connect_timeout/read_timeout/retries)
# so a test can assert the bounded SDK settings without importing the real SDK.
_botocore_config = types.ModuleType("botocore.config")


class _Config:
    def __init__(self, **kwargs):
        self.kwargs = dict(kwargs)


_botocore_config.Config = _Config
_botocore.config = _botocore_config
sys.modules.setdefault("botocore.config", _botocore_config)

import main as main_mod          # noqa: E402
import credentials as creds_mod  # noqa: E402
import kube as kube_mod          # noqa: E402
import mfa as mfa_mod            # noqa: E402

# --- Secret-like sentinels (fake values only) ------------------------------
ACCESS_KEY = "AKIA-FAKE-ACCESSKEY-0000"
SECRET_KEY = "SECRET-fake-secretaccesskey-1111"
SESSION_TOKEN = "SECRET-fake-sessiontoken-2222"
MFA_CODE = "424242"
SECRET_VALUES = (ACCESS_KEY, SECRET_KEY, SESSION_TOKEN, MFA_CODE)
CRED_SENTINEL = "CRED-SENTINEL-7766"
PATH_SENTINEL = "PATH-SENTINEL-5544"

FAKE_CREDS = {
    "AccessKeyId": ACCESS_KEY,
    "SecretAccessKey": SECRET_KEY,
    "SessionToken": SESSION_TOKEN,
    "Expiration": "2099-01-01T00:00:00Z",
}
CONFIG_DATA = {
    "cluster_name": "fake-cluster",
    "region": "eu-west-1",
    "mfa_serial": "arn:aws:iam::000000000000:mfa/fake",
}
RESP_NO_CREDS = {"ResponseMetadata": {"RequestId": "RESP-SENTINEL-NOCREDS"}}
RESP_INCOMPLETE_CREDS = {"Credentials": {"AccessKeyId": "AKIA-partial-RESP-SENTINEL-BADKEYS"}}
RESP_SENTINELS = ("RESP-SENTINEL-NOCREDS", "RESP-SENTINEL-BADKEYS")
FAKE_MFA_SERIAL = "arn:aws:iam::000000000000:mfa/fake"

_UNSET = object()


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


class _CaptureLogs:
    def __enter__(self):
        self.handler = _ListHandler()
        self.root = logging.getLogger()
        self._old_level = self.root.level
        self.root.addHandler(self.handler)
        self.root.setLevel(logging.DEBUG)
        return self

    def __exit__(self, *exc):
        self.root.removeHandler(self.handler)
        self.root.setLevel(self._old_level)
        return False

    @property
    def text(self):
        return "\n".join(self.handler.messages)


def _success_mocks(**overrides):
    m = dict(
        read_aws_config=mock.MagicMock(return_value=dict(CONFIG_DATA)),
        is_role_profile=mock.MagicMock(return_value=False),
        credentials_are_valid=mock.MagicMock(return_value=False),
        get_mfa_token=mock.MagicMock(return_value=MFA_CODE),
        get_temporary_credentials=mock.MagicMock(return_value=dict(FAKE_CREDS)),
        configure_aws_credentials=mock.MagicMock(return_value=True),
        connect_to_cluster=mock.MagicMock(return_value=True),
    )
    m.update(overrides)
    return m


def _run_main(mocks, *, force_refresh=True, environment="env-dev"):
    with _CaptureLogs() as cap:
        with mock.patch.object(main_mod, "parse_args",
                               return_value=Namespace(environment=environment,
                                                      force_refresh=force_refresh)), \
                mock.patch.object(main_mod, "configparser", mock.MagicMock()), \
                mock.patch.multiple(main_mod, **mocks):
            rc = main_mod.main()
    return rc, mocks, cap.text


# --- Builders --------------------------------------------------------------
def _role_config(profile="env", source="shared"):
    cp = configparser.ConfigParser()
    section = f"profile {profile}"
    cp.add_section(section)
    cp.set(section, "role_arn", "arn:aws:iam::222222222222:role/devops")
    cp.set(section, "source_profile", source)
    return cp


def _role_config_missing_source(profile="env"):
    cp = configparser.ConfigParser()
    section = f"profile {profile}"
    cp.add_section(section)
    cp.set(section, "role_arn", "arn:aws:iam::222222222222:role/devops")
    return cp


def _user_config(profile="env"):
    cp = configparser.ConfigParser()
    section = f"profile {profile}"
    cp.add_section(section)
    cp.set(section, "region", "eu-west-1")
    return cp


def _fake_boto3(response):
    b = mock.MagicMock()
    frozen = mock.Mock(access_key="src-access", secret_key="src-secret", token="src-token")
    b.Session.return_value.get_credentials.return_value.get_frozen_credentials.return_value = frozen
    client = b.client.return_value
    client.assume_role.return_value = response
    client.get_session_token.return_value = response
    return b


def _sentinel_creds(**over):
    base = {
        "AccessKeyId": CRED_SENTINEL + "-ak",
        "SecretAccessKey": CRED_SENTINEL + "-sk",
        "SessionToken": CRED_SENTINEL + "-tok",
        "Expiration": datetime.now(timezone.utc) + timedelta(hours=1),
    }
    base.update(over)
    return base


def _good_creds(expiration=None):
    if expiration is None:
        expiration = datetime.now(timezone.utc) + timedelta(hours=1)
    return {"AccessKeyId": "AKIA-good", "SecretAccessKey": "sk-good",
            "SessionToken": "tok-good", "Expiration": expiration}


def _write_credentials_file(path, profile="env2auth", expiration_value=_UNSET):
    lines = [f"[{profile}]",
             "aws_access_key_id = AK",
             "aws_secret_access_key = SK",
             "aws_session_token = TOK"]
    if expiration_value is not _UNSET:
        lines.append(f"{creds_mod.EXPIRATION_METADATA_KEY} = {expiration_value}")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


# ===========================================================================
# main() orchestration + exit-code contract
# ===========================================================================
class MainFlowTests(unittest.TestCase):
    def test_success_reuse_path_returns_zero(self):
        mocks = _success_mocks(credentials_are_valid=mock.MagicMock(return_value=True))
        rc, m, _ = _run_main(mocks, force_refresh=False)
        self.assertEqual(rc, 0)
        m["connect_to_cluster"].assert_called_once()
        m["get_mfa_token"].assert_not_called()
        m["get_temporary_credentials"].assert_not_called()

    def test_success_refresh_path_returns_zero(self):
        mocks = _success_mocks()
        rc, m, _ = _run_main(mocks, force_refresh=True)
        self.assertEqual(rc, 0)
        m["get_mfa_token"].assert_called_once()
        m["get_temporary_credentials"].assert_called_once()
        m["configure_aws_credentials"].assert_called_once()
        m["connect_to_cluster"].assert_called_once()

    def test_missing_config_returns_nonzero(self):
        mocks = _success_mocks(read_aws_config=mock.MagicMock(return_value=None))
        rc, m, _ = _run_main(mocks)
        self.assertNotEqual(rc, 0)
        m["connect_to_cluster"].assert_not_called()

    def test_mfa_failure_returns_nonzero_and_skips_downstream(self):
        mocks = _success_mocks(get_mfa_token=mock.MagicMock(return_value=""))
        rc, m, _ = _run_main(mocks)
        self.assertNotEqual(rc, 0)
        m["get_temporary_credentials"].assert_not_called()
        m["configure_aws_credentials"].assert_not_called()
        m["connect_to_cluster"].assert_not_called()

    def test_sts_failure_returns_nonzero_and_skips_connect(self):
        mocks = _success_mocks(get_temporary_credentials=mock.MagicMock(return_value={}))
        rc, m, _ = _run_main(mocks)
        self.assertNotEqual(rc, 0)
        m["configure_aws_credentials"].assert_not_called()
        m["connect_to_cluster"].assert_not_called()

    def test_credential_write_failure_prevents_connect(self):
        mocks = _success_mocks(configure_aws_credentials=mock.MagicMock(return_value=False))
        rc, m, _ = _run_main(mocks)
        self.assertNotEqual(rc, 0)
        m["connect_to_cluster"].assert_not_called()

    def test_connect_failure_returns_nonzero(self):
        mocks = _success_mocks(connect_to_cluster=mock.MagicMock(return_value=False))
        rc, _, _ = _run_main(mocks)
        self.assertNotEqual(rc, 0)

    def test_exit_status_is_stable_and_deterministic(self):
        codes = set()
        for _ in range(3):
            mocks = _success_mocks(connect_to_cluster=mock.MagicMock(return_value=False))
            rc, _, _ = _run_main(mocks)
            codes.add(rc)
        self.assertEqual(codes, {1})

    def test_no_secret_like_values_in_logs(self):
        for label, mocks in (
            ("success", _success_mocks()),
            ("connect-fail", _success_mocks(connect_to_cluster=mock.MagicMock(return_value=False))),
            ("write-fail", _success_mocks(configure_aws_credentials=mock.MagicMock(return_value=False))),
        ):
            _, _, log = _run_main(mocks)
            for secret in SECRET_VALUES:
                self.assertNotIn(secret, log, f"secret leaked in {label} logs")


# ===========================================================================
# main() reuse decision driven by the REAL persisted-expiration reader
# ===========================================================================
class MainReusesPersistedExpirationTests(unittest.TestCase):
    def _drive_main(self, expiration_value, *, downstream):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            _write_credentials_file(path, "env2auth", expiration_value)
            with mock.patch.object(creds_mod, "_default_credentials_path", return_value=path), \
                    mock.patch.object(main_mod, "parse_args",
                                      return_value=Namespace(environment="env-dev", force_refresh=False)), \
                    mock.patch.object(main_mod, "configparser", mock.MagicMock()), \
                    mock.patch.object(main_mod, "read_aws_config", return_value=dict(CONFIG_DATA)), \
                    mock.patch.object(main_mod, "is_role_profile", return_value=False), \
                    mock.patch.multiple(main_mod, **downstream):
                rc = main_mod.main()
            return rc

    def test_valid_stored_expiration_skips_mfa_and_sts(self):
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        downstream = dict(
            get_mfa_token=mock.MagicMock(return_value=MFA_CODE),
            get_temporary_credentials=mock.MagicMock(return_value=dict(FAKE_CREDS)),
            configure_aws_credentials=mock.MagicMock(return_value=True),
            connect_to_cluster=mock.MagicMock(return_value=True),
        )
        rc = self._drive_main(future, downstream=downstream)
        self.assertEqual(rc, 0)
        downstream["get_mfa_token"].assert_not_called()       # reuse: no MFA
        downstream["get_temporary_credentials"].assert_not_called()  # reuse: no STS
        downstream["connect_to_cluster"].assert_called_once()

    def test_expired_stored_expiration_triggers_refresh(self):
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        downstream = dict(
            get_mfa_token=mock.MagicMock(return_value=MFA_CODE),
            get_temporary_credentials=mock.MagicMock(return_value=_good_creds()),
            configure_aws_credentials=mock.MagicMock(return_value=True),
            connect_to_cluster=mock.MagicMock(return_value=True),
        )
        rc = self._drive_main(past, downstream=downstream)
        self.assertEqual(rc, 0)
        downstream["get_mfa_token"].assert_called_once()      # invalid -> refresh
        downstream["get_temporary_credentials"].assert_called_once()

    def test_missing_stored_expiration_triggers_refresh(self):
        downstream = dict(
            get_mfa_token=mock.MagicMock(return_value=MFA_CODE),
            get_temporary_credentials=mock.MagicMock(return_value=_good_creds()),
            configure_aws_credentials=mock.MagicMock(return_value=True),
            connect_to_cluster=mock.MagicMock(return_value=True),
        )
        rc = self._drive_main(_UNSET, downstream=downstream)  # no metadata key at all
        self.assertEqual(rc, 0)
        downstream["get_mfa_token"].assert_called_once()


# ===========================================================================
# credentials.credentials_are_valid — real persisted-expiration reuse reader
# ===========================================================================
class PersistedExpirationReuseTests(unittest.TestCase):
    def _valid(self, expiration_value):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            _write_credentials_file(path, "env2auth", expiration_value)
            return creds_mod.credentials_are_valid("env2auth", credentials_path=path)

    def test_valid_beyond_margin_allows_reuse(self):
        self.assertTrue(self._valid((datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()))

    def test_within_safety_margin_denies_reuse(self):
        # Inside the 60s margin -> deny.
        self.assertFalse(self._valid((datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat()))

    def test_expired_denies_reuse(self):
        self.assertFalse(self._valid((datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()))

    def test_naive_expiration_denies_reuse(self):
        self.assertFalse(self._valid("2999-01-01T00:00:00"))  # no tz offset

    def test_malformed_expiration_denies_reuse(self):
        self.assertFalse(self._valid("not-a-timestamp"))

    def test_missing_metadata_key_denies_reuse(self):
        self.assertFalse(self._valid(_UNSET))

    def test_missing_file_denies_reuse(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")  # never created
            self.assertFalse(creds_mod.credentials_are_valid("env2auth", credentials_path=path))

    def test_symlinked_credentials_denies_reuse(self):
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "real")
            _write_credentials_file(real, "env2auth",
                                    (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())
            link = os.path.join(d, "credentials")
            os.symlink(real, link)
            self.assertFalse(creds_mod.credentials_are_valid("env2auth", credentials_path=link))

    def test_reader_never_writes(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            _write_credentials_file(path, "env2auth", "not-a-timestamp")
            before = Path(path).read_text(encoding="utf-8")
            creds_mod.credentials_are_valid("env2auth", credentials_path=path)
            self.assertEqual(Path(path).read_text(encoding="utf-8"), before)
            self.assertEqual(os.listdir(d), ["credentials"])  # no temp/repair artifacts


# ===========================================================================
# credentials.configure_aws_credentials — secure atomic writer
# ===========================================================================
class CredentialsFileWriterTests(unittest.TestCase):
    def test_success_writes_profile_creds_expiration_and_0600(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            exp = datetime.now(timezone.utc) + timedelta(hours=1)
            creds = _good_creds(exp)
            self.assertTrue(creds_mod.configure_aws_credentials("env2auth", creds, credentials_path=path))
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            cp = configparser.ConfigParser()
            cp.optionxform = str
            cp.read(path, encoding="utf-8")
            self.assertEqual(cp.get("env2auth", "aws_access_key_id"), creds["AccessKeyId"])
            self.assertEqual(cp.get("env2auth", "aws_secret_access_key"), creds["SecretAccessKey"])
            self.assertEqual(cp.get("env2auth", "aws_session_token"), creds["SessionToken"])
            stored = cp.get("env2auth", creds_mod.EXPIRATION_METADATA_KEY)
            parsed = datetime.fromisoformat(stored)
            self.assertIsNotNone(parsed.tzinfo)                 # aware, UTC ISO-8601
            self.assertEqual(parsed, exp)                       # round-trips exactly

    def test_preserves_unrelated_profiles_and_options(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("[other]\naws_access_key_id = OTHER-AK\nregion = eu-west-1\n"
                         "custom_key = keepme\n\n[env2auth]\nkept = stale\n")
            self.assertTrue(creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=path))
            cp = configparser.ConfigParser()
            cp.optionxform = str
            cp.read(path, encoding="utf-8")
            self.assertEqual(cp.get("other", "aws_access_key_id"), "OTHER-AK")
            self.assertEqual(cp.get("other", "region"), "eu-west-1")
            self.assertEqual(cp.get("other", "custom_key"), "keepme")
            self.assertEqual(cp.get("env2auth", "aws_secret_access_key"), "sk-good")
            self.assertEqual(cp.get("env2auth", "kept"), "stale")  # existing key not dropped

    def test_writer_makes_no_subprocess_or_cli_call(self):
        self.assertFalse(hasattr(creds_mod, "subprocess"))  # module does not even import it
        with tempfile.TemporaryDirectory() as d, \
                mock.patch("subprocess.run") as run, \
                mock.patch("subprocess.Popen") as popen, \
                mock.patch("subprocess.check_output") as check_output:
            path = os.path.join(d, "credentials")
            self.assertTrue(creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=path))
            run.assert_not_called()
            popen.assert_not_called()
            check_output.assert_not_called()

    def test_invalid_profile_names_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            for bad in ("", "env 2auth", "env2auth\n[injected]", "a[b]", "env\t2", "env\x002", 123):
                self.assertFalse(
                    creds_mod.configure_aws_credentials(bad, _good_creds(), credentials_path=path))
            self.assertFalse(os.path.exists(path))  # nothing written

    def test_invalid_credential_mapping_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            cases = [
                "not-a-dict",
                {"AccessKeyId": "", "SecretAccessKey": "s", "SessionToken": "t",
                 "Expiration": datetime.now(timezone.utc) + timedelta(hours=1)},
                {"AccessKeyId": "a", "SecretAccessKey": "s", "SessionToken": "t"},  # no Expiration
                {"AccessKeyId": "a", "SecretAccessKey": "s", "SessionToken": "t",
                 "Expiration": "2099-01-01T00:00:00Z"},                              # not a datetime
                {"AccessKeyId": "a", "SecretAccessKey": "s", "SessionToken": "t",
                 "Expiration": datetime(2099, 1, 1)},                               # naive
            ]
            for creds in cases:
                self.assertFalse(
                    creds_mod.configure_aws_credentials("env2auth", creds, credentials_path=path))
            self.assertFalse(os.path.exists(path))

    def test_missing_parent_directory_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "nope", "credentials")  # 'nope' does not exist
            self.assertFalse(creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=path))

    def test_symlink_target_rejected_and_original_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "real")
            original = "[keep]\nk = v\n"
            with open(real, "w", encoding="utf-8") as fh:
                fh.write(original)
            link = os.path.join(d, "credentials")
            os.symlink(real, link)
            self.assertFalse(creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=link))
            self.assertEqual(Path(real).read_text(encoding="utf-8"), original)

    def test_non_regular_target_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "credentials")
            os.mkdir(target)  # a directory, not a regular file
            self.assertFalse(creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=target))

    def test_parse_failure_of_existing_file_leaves_it_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            original = "bad line without a section\n"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(original)
            self.assertFalse(creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=path))
            self.assertEqual(Path(path).read_text(encoding="utf-8"), original)

    def test_replace_failure_leaves_original_and_no_temp_files(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            original = "[env2auth]\naws_access_key_id = OLD\n"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(original)
            with mock.patch("os.replace", side_effect=OSError("simulated replace failure")):
                self.assertFalse(
                    creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=path))
            self.assertEqual(Path(path).read_text(encoding="utf-8"), original)  # untouched
            leftovers = [n for n in os.listdir(d)
                         if n.startswith(".aws_cluster_connect.") and n.endswith(".tmp")]
            self.assertEqual(leftovers, [])  # our temp file was cleaned up

    def test_failure_logs_contain_no_secret_or_path_sentinels(self):
        with tempfile.TemporaryDirectory() as d:
            subdir = os.path.join(d, PATH_SENTINEL + "-dir")
            os.mkdir(subdir)
            path = os.path.join(subdir, "credentials")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("[env2auth]\n")
            with _CaptureLogs() as cap, mock.patch("os.replace", side_effect=OSError("x")):
                creds_mod.configure_aws_credentials("env2auth", _sentinel_creds(), credentials_path=path)
            for token in (CRED_SENTINEL, PATH_SENTINEL) + SECRET_VALUES:
                self.assertNotIn(token, cap.text)

    def test_concurrent_writers_serialize_and_both_persist(self):
        # Exercise the advisory-lock path deterministically (no timing flakiness):
        # two sequential writers to the same file each fully succeed and the last
        # write wins, with all data intact and 0600 preserved.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            first = _good_creds(datetime.now(timezone.utc) + timedelta(hours=1))
            second = {"AccessKeyId": "AKIA-second", "SecretAccessKey": "sk-second",
                      "SessionToken": "tok-second",
                      "Expiration": datetime.now(timezone.utc) + timedelta(hours=2)}
            self.assertTrue(creds_mod.configure_aws_credentials("env2auth", first, credentials_path=path))
            self.assertTrue(creds_mod.configure_aws_credentials("env2auth", second, credentials_path=path))
            cp = configparser.ConfigParser()
            cp.optionxform = str
            cp.read(path, encoding="utf-8")
            self.assertEqual(cp.get("env2auth", "aws_access_key_id"), "AKIA-second")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


# ===========================================================================
# credentials.get_temporary_credentials — malformed STS response (fail closed)
# ===========================================================================
class MalformedStsResponseTests(unittest.TestCase):
    def _assert_clean_logs(self, log):
        for token in SECRET_VALUES + RESP_SENTINELS:
            self.assertNotIn(token, log)

    def test_role_path_missing_credentials_returns_empty(self):
        cfg = _role_config()
        with _CaptureLogs() as cap, mock.patch.object(creds_mod, "boto3", _fake_boto3(dict(RESP_NO_CREDS))):
            out = creds_mod.get_temporary_credentials(cfg, "env", FAKE_MFA_SERIAL, MFA_CODE)
        self.assertEqual(out, {})
        self._assert_clean_logs(cap.text)

    def test_role_path_incomplete_credentials_returns_empty(self):
        cfg = _role_config()
        with _CaptureLogs() as cap, mock.patch.object(creds_mod, "boto3", _fake_boto3(dict(RESP_INCOMPLETE_CREDS))):
            out = creds_mod.get_temporary_credentials(cfg, "env", FAKE_MFA_SERIAL, MFA_CODE)
        self.assertEqual(out, {})
        self._assert_clean_logs(cap.text)

    def test_user_path_missing_credentials_returns_empty(self):
        cfg = _user_config()
        with _CaptureLogs() as cap, mock.patch.object(creds_mod, "boto3", _fake_boto3(dict(RESP_NO_CREDS))):
            out = creds_mod.get_temporary_credentials(cfg, "env", FAKE_MFA_SERIAL, MFA_CODE)
        self.assertEqual(out, {})
        self._assert_clean_logs(cap.text)


# ===========================================================================
# credentials.get_temporary_credentials — malformed role profile (fail closed)
# ===========================================================================
class MalformedRoleProfileTests(unittest.TestCase):
    def test_missing_source_profile_returns_empty_without_calling_sts(self):
        cfg = _role_config_missing_source()
        fake = _fake_boto3({"Credentials": {}})
        with mock.patch.object(creds_mod, "boto3", fake):
            out = creds_mod.get_temporary_credentials(cfg, "env", FAKE_MFA_SERIAL, MFA_CODE)
        self.assertEqual(out, {})
        fake.client.assert_not_called()
        fake.Session.assert_not_called()

    def test_empty_source_profile_returns_empty(self):
        cfg = _role_config(source="   ")
        fake = _fake_boto3({"Credentials": {}})
        with mock.patch.object(creds_mod, "boto3", fake):
            out = creds_mod.get_temporary_credentials(cfg, "env", FAKE_MFA_SERIAL, MFA_CODE)
        self.assertEqual(out, {})
        fake.client.assert_not_called()


# ===========================================================================
# credentials._valid_sts_credentials — semantic value / Expiration validation
# ===========================================================================
class SemanticCredentialValidationTests(unittest.TestCase):
    def _reject(self, creds):
        cfg = _user_config()
        with _CaptureLogs() as cap, mock.patch.object(creds_mod, "boto3",
                                                      _fake_boto3({"Credentials": creds})):
            out = creds_mod.get_temporary_credentials(cfg, "env", FAKE_MFA_SERIAL, MFA_CODE)
        self.assertEqual(out, {})
        for token in SECRET_VALUES + RESP_SENTINELS + (CRED_SENTINEL,):
            self.assertNotIn(token, cap.text)

    def test_expiration_string_is_rejected(self):
        self._reject(_sentinel_creds(Expiration="2099-01-01T00:00:00Z"))

    def test_expiration_none_is_rejected(self):
        self._reject(_sentinel_creds(Expiration=None))

    def test_expiration_naive_datetime_is_rejected(self):
        self._reject(_sentinel_creds(Expiration=datetime(2099, 1, 1, 0, 0, 0)))

    def test_expiration_already_expired_is_rejected(self):
        self._reject(_sentinel_creds(Expiration=datetime.now(timezone.utc) - timedelta(hours=1)))

    def test_empty_access_key_is_rejected(self):
        self._reject(_sentinel_creds(AccessKeyId=""))

    def test_empty_secret_key_is_rejected(self):
        self._reject(_sentinel_creds(SecretAccessKey=""))

    def test_empty_session_token_is_rejected(self):
        self._reject(_sentinel_creds(SessionToken=""))

    def test_non_string_access_key_is_rejected(self):
        self._reject(_sentinel_creds(AccessKeyId=None))

    def test_valid_future_expiration_accepted_and_not_cached(self):
        exp = datetime.now(timezone.utc) + timedelta(hours=1)
        good = {"AccessKeyId": "AKIA-good", "SecretAccessKey": "sk-good",
                "SessionToken": "tok-good", "Expiration": exp}
        cfg = _user_config()
        fake = _fake_boto3({"Credentials": good})
        with mock.patch.object(creds_mod, "boto3", fake):
            first = creds_mod.get_temporary_credentials(cfg, "env", FAKE_MFA_SERIAL, MFA_CODE)
            second = creds_mod.get_temporary_credentials(cfg, "env", FAKE_MFA_SERIAL, MFA_CODE)
        self.assertEqual(first, good)
        self.assertEqual(second, good)
        # No in-process caching: STS is re-invoked every call (no reuse beyond expiry).
        self.assertEqual(fake.client.return_value.get_session_token.call_count, 2)
        self.assertFalse(hasattr(creds_mod, "credentials_cache"))


# ===========================================================================
# credentials.get_aws_session — expected config errors handled; bugs not masked
# ===========================================================================
class GetAwsSessionTests(unittest.TestCase):
    def test_profile_not_found_returns_none(self):
        b = mock.MagicMock()
        b.Session.side_effect = creds_mod.ProfileNotFound("env")
        with mock.patch.object(creds_mod, "boto3", b):
            self.assertIsNone(creds_mod.get_aws_session("env"))

    def test_botocore_config_error_returns_none(self):
        b = mock.MagicMock()
        b.Session.side_effect = creds_mod.BotoCoreError()
        with mock.patch.object(creds_mod, "boto3", b):
            self.assertIsNone(creds_mod.get_aws_session("env"))

    def test_programmer_error_is_not_masked(self):
        b = mock.MagicMock()
        b.Session.side_effect = TypeError("a real bug")
        with mock.patch.object(creds_mod, "boto3", b):
            with self.assertRaises(TypeError):
                creds_mod.get_aws_session("env")


# ===========================================================================
# End-to-end: a malformed STS response through main() skips write + connect
# ===========================================================================
class MalformedStsMainIntegrationTests(unittest.TestCase):
    def test_malformed_sts_via_main_skips_write_and_connect(self):
        cfg = _role_config()
        cfg.read = lambda *a, **k: []  # main calls config.read(...) — never touch ~/.aws
        configure = mock.MagicMock(return_value=True)
        connect = mock.MagicMock(return_value=True)
        with _CaptureLogs() as cap:
            with mock.patch.object(main_mod, "parse_args",
                                   return_value=Namespace(environment="env-dev", force_refresh=True)), \
                    mock.patch.object(main_mod.configparser, "ConfigParser", return_value=cfg), \
                    mock.patch.object(main_mod, "read_aws_config", return_value=dict(CONFIG_DATA)), \
                    mock.patch.object(main_mod, "is_role_profile", return_value=True), \
                    mock.patch.object(main_mod, "credentials_are_valid", return_value=False), \
                    mock.patch.object(main_mod, "get_mfa_token", return_value=MFA_CODE), \
                    mock.patch.object(main_mod, "configure_aws_credentials", configure), \
                    mock.patch.object(main_mod, "connect_to_cluster", connect), \
                    mock.patch.object(creds_mod, "boto3", _fake_boto3(dict(RESP_NO_CREDS))):
                rc = main_mod.main()
        self.assertEqual(rc, 1)
        configure.assert_not_called()
        connect.assert_not_called()
        for token in SECRET_VALUES + RESP_SENTINELS:
            self.assertNotIn(token, cap.text)


# ===========================================================================
# kube.connect_to_cluster — subprocess outcome propagation
# ===========================================================================
class ConnectToClusterTests(unittest.TestCase):
    def test_true_on_zero_exit(self):
        with mock.patch.object(kube_mod.subprocess, "run",
                               return_value=mock.Mock(returncode=0)):
            self.assertTrue(kube_mod.connect_to_cluster("c", "eu-west-1", "p"))

    def test_false_on_nonzero_exit(self):
        with mock.patch.object(kube_mod.subprocess, "run",
                               return_value=mock.Mock(returncode=254)):
            self.assertFalse(kube_mod.connect_to_cluster("c", "eu-west-1", "p"))

    def test_false_when_aws_binary_missing(self):
        with mock.patch.object(kube_mod.subprocess, "run",
                               side_effect=FileNotFoundError("aws")):
            self.assertFalse(kube_mod.connect_to_cluster("c", "eu-west-1", "p"))


# ===========================================================================
# mfa.get_mfa_token — failure returns empty, no secret leakage
# ===========================================================================
class MfaTokenTests(unittest.TestCase):
    # get_mfa_token keeps a one-time-use step record next to the shared credentials file;
    # these tests point it at a throwaway directory and a fixed clock, so no real ~/.aws
    # path is touched and nothing sleeps.
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        patches = (mock.patch.object(mfa_mod, "_state_directory", return_value=self._tmp.name),
                   mock.patch.object(mfa_mod, "_now", return_value=1_800_000_015.0),
                   mock.patch.object(mfa_mod, "_sleep", side_effect=AssertionError("unexpected wait")))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self._tmp.cleanup)

    def test_success_returns_stripped_token(self):
        with mock.patch.object(mfa_mod.subprocess, "check_output",
                               return_value=b"123456\n"):
            self.assertEqual(mfa_mod.get_mfa_token("AmazonFAKE"), "123456")

    def test_failure_returns_empty_string(self):
        err = subprocess.CalledProcessError(1, ["op", "item", "get", "AmazonFAKE", "--otp"])
        with mock.patch.object(mfa_mod.subprocess, "check_output", side_effect=err):
            self.assertEqual(mfa_mod.get_mfa_token("AmazonFAKE"), "")

    def test_failure_does_not_log_captured_output(self):
        err = subprocess.CalledProcessError(
            1, ["op", "item", "get", "AmazonFAKE", "--otp"], output=b"999111")
        with _CaptureLogs() as cap:
            with mock.patch.object(mfa_mod.subprocess, "check_output", side_effect=err):
                mfa_mod.get_mfa_token("AmazonFAKE")
        self.assertNotIn("999111", cap.text)


# ===========================================================================
# Phase 2B concurrency + TOCTOU hardening
# ===========================================================================
class ConcurrencyAndToctouTests(unittest.TestCase):
    def test_lock_is_acquired_before_reading_existing_file(self):
        """The read-modify-write reads the existing file only AFTER the lock is
        held (no pre-lock parse) — the change that removes the lost-update race."""
        events = []
        real_lock = creds_mod._open_locked
        real_read = creds_mod._read_regular_file_text

        def spy_lock(directory):
            events.append("lock")
            return real_lock(directory)

        def spy_read(path):
            events.append("read")
            return real_read(path)

        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("[other]\naws_access_key_id = OTHER\n")
            with mock.patch.object(creds_mod, "_open_locked", spy_lock), \
                    mock.patch.object(creds_mod, "_read_regular_file_text", spy_read):
                self.assertTrue(
                    creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=path))
        self.assertIn("lock", events)
        self.assertIn("read", events)
        self.assertLess(events.index("lock"), events.index("read"))  # lock BEFORE read

    def test_second_writer_reads_first_writers_committed_result(self):
        """Two writers starting from the same base file: the second reads the
        first's committed content under the lock, so neither update is lost."""
        reads = []
        real_read = creds_mod._read_regular_file_text

        def spy_read(path):
            content = real_read(path)
            reads.append(content)
            return content

        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("[base]\nk = v\n")
            with mock.patch.object(creds_mod, "_read_regular_file_text", spy_read):
                self.assertTrue(creds_mod.configure_aws_credentials("aone", _good_creds(), credentials_path=path))
                self.assertTrue(creds_mod.configure_aws_credentials("btwo", _good_creds(), credentials_path=path))
            # The second writer's read observed the first writer's committed profile.
            self.assertIsNotNone(reads[-1])
            self.assertIn("aone", reads[-1])
            self.assertIn("base", reads[-1])
            cp = configparser.ConfigParser()
            cp.optionxform = str
            cp.read(path, encoding="utf-8")
            # No lost update: base + both writers' profiles are all present.
            self.assertTrue(cp.has_section("base"))
            self.assertTrue(cp.has_section("aone"))
            self.assertTrue(cp.has_section("btwo"))
            self.assertEqual(cp.get("base", "k"), "v")

    def test_writer_rejects_expired_expiration_and_leaves_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            original = "[env2auth]\naws_access_key_id = OLD\n"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(original)
            expired = _good_creds(datetime.now(timezone.utc) - timedelta(hours=1))
            self.assertFalse(creds_mod.configure_aws_credentials("env2auth", expired, credentials_path=path))
            self.assertEqual(Path(path).read_text(encoding="utf-8"), original)

    def test_symlinked_credentials_target_fails_closed_without_touching_target(self):
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "real")
            original = "[keep]\nk = v\n"
            with open(real, "w", encoding="utf-8") as fh:
                fh.write(original)
            link = os.path.join(d, "credentials")
            os.symlink(real, link)
            self.assertFalse(creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=link))
            self.assertEqual(Path(real).read_text(encoding="utf-8"), original)  # target untouched
            self.assertTrue(os.path.islink(link))                            # link not replaced

    def test_symlinked_lock_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "credentials")
            original = "[env2auth]\naws_access_key_id = OLD\n"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(original)
            target = os.path.join(d, "lock-target")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("x")
            os.symlink(target, os.path.join(d, ".aws_cluster_connect.lock"))
            self.assertFalse(creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=path))
            self.assertEqual(Path(path).read_text(encoding="utf-8"), original)  # unchanged

    def test_non_regular_credentials_target_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "credentials")
            os.mkfifo(target)  # a FIFO is not a regular file
            self.assertFalse(creds_mod.configure_aws_credentials("env2auth", _good_creds(), credentials_path=target))

    def test_reader_fd_based_read_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "real")
            _write_credentials_file(real, "env2auth",
                                    (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())
            link = os.path.join(d, "credentials")
            os.symlink(real, link)
            self.assertIsNone(creds_mod._read_regular_file_text(link))
            self.assertFalse(creds_mod.credentials_are_valid("env2auth", credentials_path=link))


class ConnectKubeconfigTargetTests(unittest.TestCase):
    """Fake-only: subprocess.run is stubbed and records argv/kwargs; 'aws' is never run and
    no real kubeconfig is read or written."""

    def _run_connect(self, kubeconfig, *, returncode=0, timeout=False):
        calls = []

        def fake_run(argv, **kwargs):
            calls.append((argv, kwargs))
            if timeout:
                raise subprocess.TimeoutExpired(cmd=argv, timeout=kwargs.get("timeout"))
            return mock.Mock(returncode=returncode, stdout=b"", stderr=b"")

        with mock.patch.object(kube_mod.subprocess, "run", side_effect=fake_run):
            ok = kube_mod.connect_to_cluster(
                "fake-cluster", "eu-west-1", "env2auth", kubeconfig=kubeconfig)
        return ok, calls

    def test_no_target_is_legacy_no_kubeconfig_flag(self):
        ok, calls = self._run_connect(None)
        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], [
            "aws", "eks", "update-kubeconfig",
            "--name", "fake-cluster", "--region", "eu-west-1", "--profile", "env2auth"])
        self.assertNotIn("--kubeconfig", calls[0][0])

    def test_env_unset_is_legacy(self):
        calls = []

        def fake_run(argv, **kw):
            calls.append(argv)
            return mock.Mock(returncode=0)

        with mock.patch.object(kube_mod.subprocess, "run", side_effect=fake_run):
            saved = os.environ.pop("KUBECONFIG", None)
            try:
                ok = kube_mod.connect_to_cluster("c", "eu-west-1", "p")
            finally:
                if saved is not None:
                    os.environ["KUBECONFIG"] = saved
        self.assertTrue(ok)
        self.assertNotIn("--kubeconfig", calls[0])

    def test_reads_kubeconfig_from_environment(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "session.kubeconfig")
            calls = []

            def fake_run(argv, **kw):
                calls.append(argv)
                return mock.Mock(returncode=0)

            with mock.patch.dict(os.environ, {"KUBECONFIG": target}, clear=False), \
                    mock.patch.object(kube_mod.subprocess, "run", side_effect=fake_run):
                ok = kube_mod.connect_to_cluster("c", "eu-west-1", "p")
            self.assertTrue(ok)
            self.assertIn("--kubeconfig", calls[0])
            self.assertEqual(calls[0][calls[0].index("--kubeconfig") + 1], target)

    def test_valid_isolated_target_pins_kubeconfig(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "session.kubeconfig")
            ok, calls = self._run_connect(target)
            self.assertTrue(ok)
            argv = calls[0][0]
            self.assertEqual(argv.count("--kubeconfig"), 1)
            self.assertEqual(argv[argv.index("--kubeconfig") + 1], target)

    def test_existing_regular_target_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "session.kubeconfig")
            Path(target).write_text("apiVersion: v1\n", encoding="utf-8")
            ok, calls = self._run_connect(target)
            self.assertTrue(ok)
            self.assertIn("--kubeconfig", calls[0][0])

    def test_empty_kubeconfig_fails_closed_no_aws(self):
        ok, calls = self._run_connect("")
        self.assertFalse(ok)
        self.assertEqual(calls, [])

    def test_whitespace_kubeconfig_fails_closed(self):
        ok, calls = self._run_connect("   ")
        self.assertFalse(ok)
        self.assertEqual(calls, [])

    def test_multi_path_kubeconfig_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            first = os.path.join(d, "a")
            second = os.path.join(d, "b")
            ok, calls = self._run_connect(first + os.pathsep + second)
            self.assertFalse(ok)
            self.assertEqual(calls, [])

    def test_symlink_target_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "real")
            Path(real).write_text("x", encoding="utf-8")
            link = os.path.join(d, "link")
            os.symlink(real, link)
            ok, calls = self._run_connect(link)
            self.assertFalse(ok)
            self.assertEqual(calls, [])

    def test_non_regular_target_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "a-directory")
            os.mkdir(target)
            ok, calls = self._run_connect(target)
            self.assertFalse(ok)
            self.assertEqual(calls, [])

    def test_missing_parent_directory_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "nope", "session.kubeconfig")
            ok, calls = self._run_connect(target)
            self.assertFalse(ok)
            self.assertEqual(calls, [])

    def test_timeout_returns_false_with_bounded_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "session.kubeconfig")
            ok, calls = self._run_connect(target, timeout=True)
            self.assertFalse(ok)
            self.assertIn("timeout", calls[0][1])
            self.assertGreater(calls[0][1]["timeout"], 0)

    def test_subprocess_is_shell_free_and_redacts_output(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "session.kubeconfig")
            ok, calls = self._run_connect(target)
            argv, kwargs = calls[0]
            self.assertIsInstance(argv, list)
            self.assertNotIn("shell", kwargs)
            self.assertTrue(kwargs.get("capture_output"))

    def test_nonzero_exit_returns_false(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "session.kubeconfig")
            ok, calls = self._run_connect(target, returncode=254)
            self.assertFalse(ok)

    def test_invalid_target_never_touches_global_kubeconfig(self):
        for bad in ("", "   "):
            ok, calls = self._run_connect(bad)
            self.assertFalse(ok)
            self.assertEqual(calls, [])

    def test_no_argv_references_global_for_isolated_target(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "session.kubeconfig")
            ok, calls = self._run_connect(target)
            argv = calls[0][0]
            self.assertEqual(argv[argv.index("--kubeconfig") + 1], target)
            self.assertNotIn(os.path.join(".kube", "config"), " ".join(argv))


class BotocoreBoundedConfigTests(unittest.TestCase):
    def _captured_sts_config(self, cfg):
        b = mock.MagicMock()
        frozen = mock.Mock(access_key="ak", secret_key="sk", token="tok")
        (b.Session.return_value.get_credentials.return_value
         .get_frozen_credentials.return_value) = frozen
        good = {"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c",
                "Expiration": datetime.now(timezone.utc) + timedelta(hours=1)}
        b.client.return_value.assume_role.return_value = {"Credentials": good}
        b.client.return_value.get_session_token.return_value = {"Credentials": good}
        with mock.patch.object(creds_mod, "boto3", b):
            out = creds_mod.get_temporary_credentials(cfg, "env", FAKE_MFA_SERIAL, MFA_CODE)
        self.assertTrue(out)
        _, kwargs = b.client.call_args
        return kwargs.get("config")

    def _assert_bounded(self, config):
        self.assertIsNotNone(config, "STS client must use a bounded botocore Config")
        self.assertIn("connect_timeout", config.kwargs)
        self.assertIn("read_timeout", config.kwargs)
        self.assertGreater(config.kwargs["connect_timeout"], 0)
        self.assertGreater(config.kwargs["read_timeout"], 0)
        self.assertEqual(config.kwargs.get("retries"), {"total_max_attempts": 1})

    def test_role_path_sts_client_is_bounded(self):
        self._assert_bounded(self._captured_sts_config(_role_config()))

    def test_user_path_sts_client_is_bounded(self):
        self._assert_bounded(self._captured_sts_config(_user_config()))


# ===========================================================================
# STS failure diagnostics: stage, allowlisted code/operation, redaction and
# per-stage call counts. Synthetic identifiers only; every SDK boundary is faked.
# ===========================================================================
# The ClientError class credentials.py actually sees (whichever test module's shim
# was registered first in sys.modules).
ClientError = creds_mod._botocore_exceptions.ClientError
EndpointConnectionError = type("EndpointConnectionError", (creds_mod.BotoCoreError,), {})
ParamValidationError = type("ParamValidationError", (creds_mod.BotoCoreError,), {})
RegionDisabledException = type("RegionDisabledException", (ClientError,), {})

DIAG_PROFILE = "exampleenv"
DIAG_SOURCE_PROFILE = "examplesource"
DIAG_ACCOUNT = "111111111111"
DIAG_ROLE_ARN = f"arn:aws:iam::{DIAG_ACCOUNT}:role/example-diag-role"
DIAG_MFA_SERIAL = f"arn:aws:iam::{DIAG_ACCOUNT}:mfa/example-diag-device"
DIAG_MFA_CODE = "975310"
DIAG_REQUEST_ID = "REQUEST-ID-SENTINEL-6f6f"
DIAG_MESSAGE = "MESSAGE-SENTINEL MultiFactorAuthentication failed for example-diag-device"
DIAG_SRC_ACCESS = "SRC-ACCESS-SENTINEL-3131"
DIAG_SRC_SECRET = "SRC-SECRET-SENTINEL-3232"
DIAG_SRC_TOKEN = "SRC-TOKEN-SENTINEL-3333"
DIAG_SENTINELS = SECRET_VALUES + (
    DIAG_ACCOUNT, DIAG_ROLE_ARN, DIAG_MFA_SERIAL, DIAG_MFA_CODE, DIAG_REQUEST_ID,
    "MESSAGE-SENTINEL", DIAG_SRC_ACCESS, DIAG_SRC_SECRET, DIAG_SRC_TOKEN,
)

EXPECTED_REPORTABLE_CODES = frozenset({
    "AccessDenied", "ExpiredToken", "ExpiredTokenException", "IncompleteSignature",
    "InternalFailure", "InvalidClientTokenId", "InvalidParameterValue",
    "MalformedPolicyDocument", "MissingAuthenticationToken", "OptInRequired",
    "PackedPolicyTooLarge", "RegionDisabledException", "RequestExpired",
    "ServiceUnavailable", "SignatureDoesNotMatch", "Throttling", "ThrottlingException",
    "ValidationError",
})


def _sts_error_response(code="AccessDenied", status=403):
    """A service error payload carrying sentinels in every field that must never be logged."""
    return {
        "Error": {"Type": "Sender", "Code": code, "Message": DIAG_MESSAGE},
        "ResponseMetadata": {"RequestId": DIAG_REQUEST_ID, "HTTPStatusCode": status},
        # Hostile extras a real service would not echo; they must still never be logged.
        "Credentials": {"AccessKeyId": ACCESS_KEY, "SecretAccessKey": SECRET_KEY,
                        "SessionToken": SESSION_TOKEN},
        "RoleArn": DIAG_ROLE_ARN, "SerialNumber": DIAG_MFA_SERIAL, "TokenCode": DIAG_MFA_CODE,
    }


def _assert_no_sentinels(test, text, label=""):
    for token in DIAG_SENTINELS:
        test.assertNotIn(token, text, f"sentinel leaked {label}")


class StsFailureDescriptionTests(unittest.TestCase):
    """describe_aws_failure: fixed vocabulary, allowlists, class-name fallback."""

    def _describe(self, exc):
        out = creds_mod.describe_aws_failure(exc)
        _assert_no_sentinels(self, out, f"for {type(exc).__name__}")
        self.assertNotIn(str(exc), out)
        return out

    def test_allowlists_are_exactly_the_documented_sets(self):
        self.assertEqual(creds_mod._REPORTABLE_AWS_ERROR_CODES, EXPECTED_REPORTABLE_CODES)
        self.assertEqual(creds_mod._REPORTABLE_STS_OPERATIONS,
                         frozenset({"AssumeRole", "GetSessionToken"}))

    def test_allowlisted_codes_and_operations_are_reported(self):
        for code in sorted(EXPECTED_REPORTABLE_CODES):
            for op in ("AssumeRole", "GetSessionToken"):
                with self.subTest(code=code, op=op):
                    exc = ClientError(_sts_error_response(code, 400), op)
                    # AccessDenied gains a fixed-vocabulary reason; the sentinel message
                    # names MultiFactorAuthentication, so the reason is mfa_code_rejected.
                    reason = " reason=mfa_code_rejected" if code == "AccessDenied" else ""
                    self.assertEqual(self._describe(exc),
                                     f"ClientError code={code} operation={op} http=400{reason}")

    def test_modeled_client_error_subclass_keeps_its_class_name(self):
        exc = RegionDisabledException(_sts_error_response("RegionDisabledException", 403),
                                      "AssumeRole")
        self.assertEqual(self._describe(exc),
                         "RegionDisabledException code=RegionDisabledException "
                         "operation=AssumeRole http=403")

    def test_malformed_responses_report_code_unavailable(self):
        malformed = (
            None, "not-a-dict " + SECRET_KEY, [], {}, {"Error": "AccessDenied"},
            {"Error": None}, {"Error": {}}, {"Error": {"Code": None}}, {"Error": {"Code": ""}},
            {"Error": {"Code": 403}}, {"Error": {"Code": ["AccessDenied"]}},
            {"Error": {"Code": b"AccessDenied"}},
        )
        for response in malformed:
            with self.subTest(response=repr(response)[:40]):
                self.assertEqual(self._describe(ClientError(response, "AssumeRole")),
                                 "ClientError code=unavailable operation=AssumeRole")

    def test_unknown_code_values_are_never_echoed(self):
        class _SneakyStr(str):
            pass
        unknown = ("SomethingNew", "accessdenied", "AccessDenied ", "AccessDenied\nInjected",
                   "<b>AccessDenied</b>", "X" * 10240, SECRET_KEY, DIAG_ROLE_ARN, DIAG_ACCOUNT)
        for code in unknown:
            with self.subTest(code=code[:30]):
                out = self._describe(ClientError({"Error": {"Code": code}}, "AssumeRole"))
                self.assertEqual(out, "ClientError code=unrecognized operation=AssumeRole")
        # A str SUBCLASS is not trusted, even when it compares equal to an allowlisted code.
        out = self._describe(ClientError({"Error": {"Code": _SneakyStr("AccessDenied")}},
                                          "AssumeRole"))
        self.assertEqual(out, "ClientError code=unavailable operation=AssumeRole")

    def test_operation_name_is_allowlisted(self):
        cases = ((None, "unavailable"), ("", "unavailable"), (42, "unavailable"),
                 ("DescribeCluster", "unrecognized"), ("AssumeRole ", "unrecognized"),
                 (SECRET_KEY, "unrecognized"), ("GetSessionToken", "GetSessionToken"))
        for op, expected in cases:
            with self.subTest(op=op):
                out = self._describe(ClientError({"Error": {"Code": "AccessDenied"}}, op))
                self.assertEqual(out, f"ClientError code=AccessDenied operation={expected} "
                                      "reason=unavailable")

    def test_http_status_must_be_a_real_int_in_range(self):
        class _SneakyInt(int):
            def __format__(self, spec):
                return SECRET_KEY

            __str__ = __repr__ = lambda self: SECRET_KEY
        rejected = (True, False, "403", 403.0, 99, 600, -1, None, [403], {"code": 403},
                    _SneakyInt(403))
        for status in rejected:
            with self.subTest(status=status):
                out = self._describe(ClientError(_sts_error_response("AccessDenied", status),
                                                 "AssumeRole"))
                self.assertEqual(out, "ClientError code=AccessDenied operation=AssumeRole "
                                      "reason=mfa_code_rejected")
        for status in (100, 403, 599):
            with self.subTest(status=status):
                out = self._describe(ClientError(_sts_error_response("AccessDenied", status),
                                                 "AssumeRole"))
                self.assertEqual(out, f"ClientError code=AccessDenied operation=AssumeRole "
                                      f"http={status} reason=mfa_code_rejected")
        bad_metadata = {"Error": {"Code": "Throttling"}, "ResponseMetadata": "403"}
        self.assertEqual(self._describe(ClientError(bad_metadata, "AssumeRole")),
                         "ClientError code=Throttling operation=AssumeRole")

    def test_non_client_errors_fall_back_to_class_name(self):
        cases = (
            (RuntimeError(f"boom {SECRET_KEY} {DIAG_ROLE_ARN}"), "RuntimeError"),
            (EndpointConnectionError(f"https://sts.example.invalid {DIAG_REQUEST_ID}"),
             "EndpointConnectionError"),
            (ParamValidationError(f"TokenCode={DIAG_MFA_CODE}"), "ParamValidationError"),
            (creds_mod.ProfileNotFound(DIAG_SOURCE_PROFILE), creds_mod.ProfileNotFound.__name__),
        )
        for exc, expected in cases:
            with self.subTest(exc=expected):
                self.assertEqual(self._describe(exc), expected)

    def test_response_attribute_on_a_non_client_error_is_ignored(self):
        exc = RuntimeError("payload " + SESSION_TOKEN)
        exc.response = _sts_error_response("AccessDenied", 403)
        exc.operation_name = "AssumeRole"
        self.assertEqual(self._describe(exc), "RuntimeError")

    def test_unsafe_class_names_are_replaced(self):
        hostile = type(f"Bad Name<{SECRET_KEY}>", (Exception,), {})
        too_long = type("E" * 65, (Exception,), {})
        self.assertEqual(self._describe(hostile("hostile-message")), "Exception")
        self.assertEqual(self._describe(too_long("too-long-message")), "Exception")
        hostile_client = type(f"Client Error {SECRET_KEY}", (ClientError,), {})
        self.assertEqual(
            self._describe(hostile_client(_sts_error_response("AccessDenied", 403), "AssumeRole")),
            "ClientError code=AccessDenied operation=AssumeRole http=403 reason=mfa_code_rejected")

    def test_unreadable_response_falls_back_to_class_name(self):
        class RaisingResponseError(ClientError):
            @property
            def response(self):
                raise RuntimeError("response access " + SECRET_KEY)

            @response.setter
            def response(self, value):
                pass

        class RaisingDict(dict):
            def get(self, *a, **k):
                raise RuntimeError("dict access " + SECRET_KEY)

        self.assertEqual(self._describe(RaisingResponseError({}, "AssumeRole")),
                         "RaisingResponseError")
        self.assertEqual(self._describe(ClientError(RaisingDict(), "AssumeRole")), "ClientError")


def _diag_role_config(profile=DIAG_PROFILE):
    cp = configparser.ConfigParser()
    section = f"profile {profile}"
    cp.add_section(section)
    cp.set(section, "role_arn", DIAG_ROLE_ARN)
    cp.set(section, "source_profile", DIAG_SOURCE_PROFILE)
    return cp


def _diag_user_config(profile=DIAG_PROFILE):
    cp = configparser.ConfigParser()
    cp.add_section(f"profile {profile}")
    return cp


def _staged_boto3(*, session_exc=None, no_credentials=False, credentials_exc=None,
                  frozen_exc=None, client_exc=None, call_exc=None, response=None):
    """Fake boto3 that fails at exactly one chosen point and records every SDK operation."""
    b = mock.MagicMock()
    if session_exc is not None:
        b.Session.side_effect = session_exc
    session = b.Session.return_value
    if no_credentials:
        session.get_credentials.return_value = None
    elif credentials_exc is not None:
        session.get_credentials.side_effect = credentials_exc
    elif frozen_exc is not None:
        session.get_credentials.return_value.get_frozen_credentials.side_effect = frozen_exc
    else:
        session.get_credentials.return_value.get_frozen_credentials.return_value = mock.Mock(
            access_key=DIAG_SRC_ACCESS, secret_key=DIAG_SRC_SECRET, token=DIAG_SRC_TOKEN)
    if client_exc is not None:
        b.client.side_effect = client_exc
    client = b.client.return_value
    ok = response if response is not None else {"Credentials": _sentinel_creds(
        AccessKeyId=ACCESS_KEY, SecretAccessKey=SECRET_KEY, SessionToken=SESSION_TOKEN)}
    for op in ("assume_role", "get_session_token"):
        if call_exc is not None:
            getattr(client, op).side_effect = call_exc
        else:
            getattr(client, op).return_value = ok
    return b, client


def _failure_lines(log_text):
    return [line for line in log_text.splitlines()
            if line.startswith("[get_temporary_credentials]") and " failed for profile " in line]


class StsFailureStageTests(unittest.TestCase):
    """get_temporary_credentials: stage label, detail and actual per-stage SDK call counts."""

    def _run(self, cfg, b):
        with _CaptureLogs() as cap, mock.patch.object(creds_mod, "boto3", b):
            out = creds_mod.get_temporary_credentials(cfg, DIAG_PROFILE, DIAG_MFA_SERIAL,
                                                      DIAG_MFA_CODE)
        self.assertEqual(out, {})
        _assert_no_sentinels(self, cap.text, "in logs")
        lines = _failure_lines(cap.text)
        self.assertEqual(len(lines), 1, cap.text)
        return lines[0]

    def _counts(self, b, client):
        return (b.Session.call_count, b.client.call_count,
                client.assume_role.call_count, client.get_session_token.call_count)

    # -- role path (AssumeRole) ---------------------------------------------
    def test_role_source_profile_not_found(self):
        b, client = _staged_boto3(session_exc=creds_mod.ProfileNotFound(DIAG_SOURCE_PROFILE))
        line = self._run(_diag_role_config(), b)
        self.assertEqual(line, "[get_temporary_credentials] assume_role failed for profile "
                               f"'{DIAG_PROFILE}' (stage=source_credentials, "
                               f"{creds_mod.ProfileNotFound.__name__}).")
        self.assertEqual(self._counts(b, client), (1, 0, 0, 0))

    def test_role_source_get_credentials_none_is_handled(self):
        b, client = _staged_boto3(no_credentials=True)
        line = self._run(_diag_role_config(), b)
        self.assertEqual(line, "[get_temporary_credentials] assume_role failed for profile "
                               f"'{DIAG_PROFILE}' (stage=source_credentials, "
                               "no credentials resolved).")
        self.assertNotIn("AttributeError", line)
        self.assertEqual(self._counts(b, client), (1, 0, 0, 0))

    def test_role_source_provider_client_error(self):
        b, client = _staged_boto3(credentials_exc=ClientError(
            _sts_error_response("AccessDenied", 403), "GetRoleCredentials"))
        line = self._run(_diag_role_config(), b)
        self.assertIn("(stage=source_credentials, ClientError code=AccessDenied "
                      "operation=unrecognized http=403 reason=mfa_code_rejected).", line)
        self.assertEqual(self._counts(b, client), (1, 0, 0, 0))

    def test_role_source_frozen_credentials_error(self):
        b, client = _staged_boto3(frozen_exc=RuntimeError("frozen " + DIAG_SRC_SECRET))
        line = self._run(_diag_role_config(), b)
        self.assertIn("(stage=source_credentials, RuntimeError).", line)
        self.assertEqual(self._counts(b, client), (1, 0, 0, 0))

    def test_role_sts_client_construction_failure(self):
        b, client = _staged_boto3(client_exc=creds_mod.ProfileNotFound("ambient-profile"))
        line = self._run(_diag_role_config(), b)
        self.assertIn(f"(stage=sts_client, {creds_mod.ProfileNotFound.__name__}).", line)
        self.assertEqual(self._counts(b, client), (1, 1, 0, 0))

    def test_role_sts_call_client_error(self):
        b, client = _staged_boto3(call_exc=ClientError(_sts_error_response("AccessDenied", 403),
                                                       "AssumeRole"))
        line = self._run(_diag_role_config(), b)
        self.assertEqual(line, "[get_temporary_credentials] assume_role failed for profile "
                               f"'{DIAG_PROFILE}' (stage=sts_call, ClientError "
                               "code=AccessDenied operation=AssumeRole http=403 "
                               "reason=mfa_code_rejected).")
        self.assertEqual(self._counts(b, client), (1, 1, 1, 0))

    def test_role_sts_call_modeled_subclass(self):
        b, client = _staged_boto3(call_exc=RegionDisabledException(
            _sts_error_response("RegionDisabledException", 403), "AssumeRole"))
        line = self._run(_diag_role_config(), b)
        self.assertIn("(stage=sts_call, RegionDisabledException code=RegionDisabledException "
                      "operation=AssumeRole http=403).", line)
        self.assertEqual(self._counts(b, client), (1, 1, 1, 0))

    def test_role_sts_call_non_client_errors(self):
        for exc, name in ((EndpointConnectionError("conn " + DIAG_REQUEST_ID),
                           "EndpointConnectionError"),
                          (ParamValidationError("TokenCode " + DIAG_MFA_CODE),
                           "ParamValidationError"),
                          (RuntimeError("raw " + SECRET_KEY), "RuntimeError")):
            with self.subTest(name=name):
                b, client = _staged_boto3(call_exc=exc)
                line = self._run(_diag_role_config(), b)
                self.assertIn(f"(stage=sts_call, {name}).", line)
                self.assertEqual(self._counts(b, client), (1, 1, 1, 0))

    # -- user path (GetSessionToken) ----------------------------------------
    def test_user_session_unavailable(self):
        b, client = _staged_boto3(session_exc=creds_mod.ProfileNotFound(DIAG_PROFILE))
        line = self._run(_diag_user_config(), b)
        self.assertEqual(line, "[get_temporary_credentials] get_session_token failed for "
                               f"profile '{DIAG_PROFILE}' (stage=source_credentials, "
                               "session unavailable).")
        self.assertEqual(self._counts(b, client), (1, 0, 0, 0))

    def test_user_get_credentials_none_is_handled(self):
        b, client = _staged_boto3(no_credentials=True)
        line = self._run(_diag_user_config(), b)
        self.assertIn("(stage=source_credentials, no credentials resolved).", line)
        self.assertEqual(self._counts(b, client), (1, 0, 0, 0))

    def test_user_sts_client_construction_failure(self):
        b, client = _staged_boto3(client_exc=ValueError("client " + SECRET_KEY))
        line = self._run(_diag_user_config(), b)
        self.assertIn("(stage=sts_client, ValueError).", line)
        self.assertEqual(self._counts(b, client), (1, 1, 0, 0))

    def test_user_sts_call_client_error(self):
        b, client = _staged_boto3(call_exc=ClientError(
            _sts_error_response("InvalidClientTokenId", 403), "GetSessionToken"))
        line = self._run(_diag_user_config(), b)
        self.assertIn("(stage=sts_call, ClientError code=InvalidClientTokenId "
                      "operation=GetSessionToken http=403).", line)
        self.assertEqual(self._counts(b, client), (1, 1, 0, 1))


def _tree_digest(directory):
    digest = {}
    for root, _dirs, files in os.walk(directory):
        for name in files:
            path = os.path.join(root, name)
            with open(path, "rb") as fh:
                digest[os.path.relpath(path, directory)] = hashlib.sha256(fh.read()).hexdigest()
    return digest


class StsFailureMainFlowTests(unittest.TestCase):
    """main() end to end with synthetic config/credentials/kubeconfig files in a temporary
    directory. Only the SDK, the MFA lookup and the aws CLI are faked."""

    KUBE_SENTINEL = "apiVersion: v1\n# KUBECONFIG-SENTINEL-8080\n"

    def _drive(self, b, *, role=True, reuse=False):
        with tempfile.TemporaryDirectory() as d:
            cfg_path = os.path.join(d, "config")
            creds_path = os.path.join(d, "credentials")
            kube_path = os.path.join(d, "session.kubeconfig")
            role_lines = ([f"role_arn = {DIAG_ROLE_ARN}", f"source_profile = {DIAG_SOURCE_PROFILE}"]
                          if role else [])
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join([f"[profile {DIAG_PROFILE}]", "cluster_name = example-cluster",
                                    "region = eu-west-1", f"mfa_serial = {DIAG_MFA_SERIAL}"]
                                   + role_lines) + "\n")
            expiration = datetime.now(timezone.utc) + (timedelta(hours=1) if reuse
                                                       else -timedelta(hours=1))
            with open(creds_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join([
                    f"[{DIAG_SOURCE_PROFILE}]",
                    f"aws_access_key_id = {DIAG_SRC_ACCESS}",
                    f"aws_secret_access_key = {DIAG_SRC_SECRET}",
                    f"[{DIAG_PROFILE}2auth]",
                    f"aws_access_key_id = {CRED_SENTINEL}-ak",
                    f"aws_secret_access_key = {CRED_SENTINEL}-sk",
                    f"aws_session_token = {CRED_SENTINEL}-tok",
                    f"{creds_mod.EXPIRATION_METADATA_KEY} = {expiration.isoformat()}",
                ]) + "\n")
            with open(kube_path, "w", encoding="utf-8") as fh:
                fh.write(self.KUBE_SENTINEL)
            before = _tree_digest(d)

            env = {k: v for k, v in os.environ.items()
                   if not k.startswith("AWS_") and k != "KUBECONFIG"}
            env.update(AWS_CONFIG_FILE=cfg_path, AWS_SHARED_CREDENTIALS_FILE=creds_path,
                       KUBECONFIG=kube_path)
            mfa = mock.MagicMock(return_value=DIAG_MFA_CODE)
            run = mock.MagicMock(return_value=mock.Mock(returncode=0))
            out, err = io.StringIO(), io.StringIO()
            with _CaptureLogs() as cap, contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err), \
                    mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(main_mod, "parse_args",
                                      return_value=Namespace(environment=DIAG_PROFILE,
                                                             force_refresh=False)), \
                    mock.patch.object(main_mod, "get_mfa_token", mfa), \
                    mock.patch.object(creds_mod, "boto3", b), \
                    mock.patch.object(kube_mod.subprocess, "run", run), \
                    mock.patch.object(creds_mod.os, "replace", wraps=os.replace) as replace:
                rc = main_mod.main()
            after = _tree_digest(d)
            with open(creds_path, encoding="utf-8") as fh:
                creds_after = fh.read()
        return Namespace(rc=rc, log=cap.text, out=out.getvalue(), err=err.getvalue(), mfa=mfa,
                         run=run, replace=replace, before=before, after=after,
                         creds_after=creds_after, kube_path=kube_path)

    def _assert_failed_without_side_effects(self, r, stage_fragment):
        self.assertEqual(r.rc, 1)
        self.assertEqual(r.mfa.call_count, 1)            # one MFA lookup, no retry
        self.assertEqual(r.replace.call_count, 0)        # no credential write
        self.assertEqual(r.run.call_count, 0)            # no 'aws eks update-kubeconfig'
        self.assertEqual(r.after, r.before)              # files byte-identical, none added
        self.assertIn("[main] Failed to obtain temporary credentials.", r.log)
        lines = _failure_lines(r.log)
        self.assertEqual(len(lines), 1, r.log)
        self.assertIn(stage_fragment, lines[0])
        for text, label in ((r.log, "log"), (r.out, "stdout"), (r.err, "stderr")):
            _assert_no_sentinels(self, text, f"in {label}")
            self.assertNotIn(CRED_SENTINEL, text)

    def _counts(self, b, client):
        return (b.Session.call_count, b.client.call_count,
                client.assume_role.call_count, client.get_session_token.call_count)

    def test_source_credentials_failure_makes_no_client_or_call(self):
        b, client = _staged_boto3(no_credentials=True)
        r = self._drive(b)
        self._assert_failed_without_side_effects(
            r, "(stage=source_credentials, no credentials resolved)")
        self.assertEqual(self._counts(b, client), (1, 0, 0, 0))

    def test_source_session_error_makes_no_client_or_call(self):
        b, client = _staged_boto3(session_exc=creds_mod.ProfileNotFound(DIAG_SOURCE_PROFILE))
        r = self._drive(b)
        self._assert_failed_without_side_effects(r, "(stage=source_credentials, ")
        self.assertEqual(self._counts(b, client), (1, 0, 0, 0))

    def test_sts_client_failure_makes_no_call(self):
        b, client = _staged_boto3(client_exc=creds_mod.ProfileNotFound("ambient-profile"))
        r = self._drive(b)
        self._assert_failed_without_side_effects(r, "(stage=sts_client, ")
        self.assertEqual(self._counts(b, client), (1, 1, 0, 0))

    def test_sts_call_failure_makes_exactly_one_call_and_no_write_or_connect(self):
        for exc in (ClientError(_sts_error_response("AccessDenied", 403), "AssumeRole"),
                    ClientError(None, "AssumeRole"),
                    RegionDisabledException(_sts_error_response("RegionDisabledException", 403),
                                            "AssumeRole"),
                    EndpointConnectionError("conn " + DIAG_REQUEST_ID)):
            with self.subTest(exc=type(exc).__name__):
                b, client = _staged_boto3(call_exc=exc)
                r = self._drive(b)
                self._assert_failed_without_side_effects(r, "(stage=sts_call, ")
                self.assertEqual(self._counts(b, client), (1, 1, 1, 0))

    def test_user_path_sts_call_failure(self):
        b, client = _staged_boto3(call_exc=ClientError(
            _sts_error_response("ExpiredToken", 403), "GetSessionToken"))
        r = self._drive(b, role=False)
        self._assert_failed_without_side_effects(
            r, "(stage=sts_call, ClientError code=ExpiredToken operation=GetSessionToken "
               "http=403)")
        self.assertEqual(self._counts(b, client), (1, 1, 0, 1))

    def test_success_path_is_unchanged(self):
        b, client = _staged_boto3()
        r = self._drive(b)
        self.assertEqual(r.rc, 0)
        self.assertEqual(r.mfa.call_count, 1)
        b.Session.assert_called_once_with(profile_name=DIAG_SOURCE_PROFILE)
        self.assertEqual(b.client.call_count, 1)
        args, kwargs = b.client.call_args
        self.assertEqual(args, ("sts",))
        self.assertEqual((kwargs["aws_access_key_id"], kwargs["aws_secret_access_key"],
                          kwargs["aws_session_token"]),
                         (DIAG_SRC_ACCESS, DIAG_SRC_SECRET, DIAG_SRC_TOKEN))
        self.assertEqual(kwargs["config"].kwargs.get("retries"), {"total_max_attempts": 1})
        client.assume_role.assert_called_once_with(
            RoleArn=DIAG_ROLE_ARN, RoleSessionName=f"{DIAG_PROFILE}-session",
            DurationSeconds=3600, SerialNumber=DIAG_MFA_SERIAL, TokenCode=DIAG_MFA_CODE)
        self.assertEqual(r.replace.call_count, 1)        # one atomic credential write
        self.assertEqual(r.run.call_count, 1)            # one kubeconfig update
        argv = r.run.call_args[0][0]
        self.assertEqual(argv[:3], ["aws", "eks", "update-kubeconfig"])
        self.assertEqual(argv[argv.index("--profile") + 1], f"{DIAG_PROFILE}2auth")
        self.assertEqual(argv[argv.index("--kubeconfig") + 1], r.kube_path)
        self.assertIn(f"aws_access_key_id = {ACCESS_KEY}", r.creds_after)
        self.assertEqual(_failure_lines(r.log), [])
        for text in (r.log, r.out, r.err):
            _assert_no_sentinels(self, text, "on success")

    def test_reuse_path_is_unchanged(self):
        b, client = _staged_boto3()
        r = self._drive(b, reuse=True)
        self.assertEqual(r.rc, 0)
        self.assertEqual(r.mfa.call_count, 0)
        self.assertEqual(self._counts(b, client), (0, 0, 0, 0))
        self.assertEqual(r.replace.call_count, 0)
        self.assertEqual(r.run.call_count, 1)
        self.assertEqual(r.after, r.before)
        for text in (r.log, r.out, r.err):
            _assert_no_sentinels(self, text, "on reuse")


if __name__ == "__main__":
    unittest.main(verbosity=2)
