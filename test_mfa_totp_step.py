#!/usr/bin/env python3
"""Hermetic, fake-only tests for the MFA one-time-code guard and the AccessDenied reason.

Background: AWS accepts each MFA one-time code once. Profiles that share one MFA
device share one 1Password item, and 1Password returns the same code for a whole
30-second TOTP step, so a second connect within that step (or an immediate retry)
reused a spent code and STS answered AccessDenied 403.

Covered:
  * get_mfa_token waits for the next TOTP step when the current step of the same
    1Password item was already used, and never otherwise;
  * the step record: 0600, symlink refused, only a hash and a step number (no code,
    item name, serial), malformed record repaired, stale entries pruned, wait capped;
  * fallback when the record is unusable: wait for the next step (fresh code anyway);
  * two concurrent processes never receive codes from the same step;
  * main(): two environments sharing a source profile, connected back to back, use
    two different steps;
  * describe_aws_failure adds a fixed-vocabulary AccessDenied reason and never
    quotes the service message.

No test reads the real ~/.aws tree, runs 1Password (`op`), contacts AWS or the
network. Run with:  python3 -m unittest test_mfa_totp_step -v
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from argparse import Namespace
from unittest import mock

# --- Hermetic import shims (same pattern as the other suites) ---------------
_boto3 = types.ModuleType("boto3")
_boto3.Session = lambda *a, **k: None
_boto3.client = lambda *a, **k: None
sys.modules.setdefault("boto3", _boto3)
_botocore = types.ModuleType("botocore")
_botocore_exc = types.ModuleType("botocore.exceptions")


class _BotoCoreError(Exception):
    pass


class _ProfileNotFound(_BotoCoreError):
    pass


class _ClientError(Exception):
    def __init__(self, error_response, operation_name):
        self.response = error_response
        self.operation_name = operation_name
        super().__init__(f"An error occurred calling {operation_name!r}: {error_response!r}")


_ClientError.__name__ = _ClientError.__qualname__ = "ClientError"
_botocore_exc.BotoCoreError = _BotoCoreError
_botocore_exc.ProfileNotFound = _ProfileNotFound
_botocore_exc.ClientError = _ClientError
_botocore.exceptions = _botocore_exc
sys.modules.setdefault("botocore", _botocore)
sys.modules.setdefault("botocore.exceptions", _botocore_exc)
_botocore_config = types.ModuleType("botocore.config")


class _Config:
    def __init__(self, **kwargs):
        self.kwargs = dict(kwargs)


_botocore_config.Config = _Config
_botocore.config = _botocore_config
sys.modules.setdefault("botocore.config", _botocore_config)

import credentials as creds_mod     # noqa: E402
import main as main_mod             # noqa: E402
import mfa as mfa_mod               # noqa: E402

ClientError = sys.modules["botocore.exceptions"].ClientError
HERE = os.path.dirname(os.path.abspath(__file__))
P = mfa_mod.TOTP_PERIOD_SECONDS
T0 = 1_800_000_000.0            # a step boundary (1_800_000_000 is divisible by 30)
ITEM = "AmazonCOMMON"
OTHER_ITEM = "AmazonOTHER"


class _Clock:
    """Fake clock: time only moves when the guard sleeps or a test advances it."""

    def __init__(self, t):
        self.t = float(t)
        self.sleeps = []

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.t += seconds


class _Env:
    """A throwaway state directory, fake clock and fake `op` (code = step number)."""

    def __init__(self, test, t=T0, fetch=None):
        self.tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name
        self.clock = _Clock(t)
        self.fetched = []

        def _fake_fetch(service_name):
            code = "%06d" % (int(self.clock.t // P) % 1_000_000)
            self.fetched.append((service_name, code))
            return code

        for name, value in (("_state_directory", mock.MagicMock(return_value=self.dir)),
                            ("_now", self.clock.now), ("_sleep", self.clock.sleep),
                            ("_fetch_totp", fetch or _fake_fetch)):
            p = mock.patch.object(mfa_mod, name, value)
            p.start()
            test.addCleanup(p.stop)

    @property
    def record(self):
        return os.path.join(self.dir, mfa_mod._STATE_FILENAME)


class StepGuardTests(unittest.TestCase):
    def test_first_use_does_not_wait_and_records_the_step(self):
        e = _Env(self, t=T0 + 5)
        self.assertEqual(mfa_mod.get_mfa_token(ITEM), "%06d" % (int(T0 // P) % 1_000_000))
        self.assertEqual(e.clock.sleeps, [])
        data = json.load(open(e.record))
        self.assertEqual(data["steps"], {mfa_mod._item_key(ITEM): int(T0 // P)})

    def test_same_item_same_step_waits_for_the_next_step(self):
        e = _Env(self, t=T0 + 5)
        first = mfa_mod.get_mfa_token(ITEM)
        second = mfa_mod.get_mfa_token(ITEM)
        self.assertNotEqual(first, second)
        self.assertEqual(len(e.clock.sleeps), 1)
        self.assertAlmostEqual(e.clock.sleeps[0], (P - 5) + mfa_mod.STEP_MARGIN_SECONDS)
        self.assertEqual(int(e.clock.t // P), int(T0 // P) + 1)

    def test_rapid_sequence_every_attempt_gets_a_fresh_code(self):
        # One environment connects, then another environment is tried three times 7, 12 and
        # 16 s later, all on the same 1Password item: each must get a code from a new step.
        e = _Env(self, t=T0 + 1)
        codes = [mfa_mod.get_mfa_token(ITEM)]
        for gap in (7, 5, 4):
            e.clock.t += gap
            codes.append(mfa_mod.get_mfa_token(ITEM))
        self.assertEqual(len(set(codes)), 4, codes)
        self.assertEqual(len(e.clock.sleeps), 3)
        self.assertTrue(all(s <= mfa_mod.MAX_WAIT_SECONDS for s in e.clock.sleeps))

    def test_different_item_in_the_same_step_does_not_wait(self):
        e = _Env(self, t=T0 + 5)
        mfa_mod.get_mfa_token(ITEM)
        mfa_mod.get_mfa_token(OTHER_ITEM)
        self.assertEqual(e.clock.sleeps, [])
        self.assertEqual(len(json.load(open(e.record))["steps"]), 2)

    def test_next_step_does_not_wait(self):
        e = _Env(self, t=T0 + 25)
        mfa_mod.get_mfa_token(ITEM)
        e.clock.t = T0 + P + 1
        mfa_mod.get_mfa_token(ITEM)
        self.assertEqual(e.clock.sleeps, [])

    def test_failed_fetch_records_nothing(self):
        e = _Env(self, t=T0 + 5, fetch=mock.MagicMock(return_value=""))
        self.assertEqual(mfa_mod.get_mfa_token(ITEM), "")
        self.assertEqual(os.path.getsize(e.record), 0)
        mfa_mod.get_mfa_token(ITEM)
        self.assertEqual(e.clock.sleeps, [])

    def test_fetch_across_a_boundary_records_the_later_step(self):
        e = _Env(self, t=T0 + P - 0.01)

        def _slow_fetch(name):
            e.clock.t += 0.02          # the boundary passes during `op`
            return "111111"
        with mock.patch.object(mfa_mod, "_fetch_totp", _slow_fetch):
            mfa_mod.get_mfa_token(ITEM)
        self.assertEqual(json.load(open(e.record))["steps"][mfa_mod._item_key(ITEM)], int(T0 // P) + 1)

    def test_record_holds_no_code_item_name_or_serial(self):
        e = _Env(self, t=T0 + 5, fetch=mock.MagicMock(return_value="917253"))
        code = mfa_mod.get_mfa_token(ITEM)
        raw = open(e.record, "rb").read()
        for forbidden in (code.encode(), ITEM.encode(), b"COMMON", b"arn:", b"mfa"):
            self.assertNotIn(forbidden, raw)

    def test_record_is_0600_and_a_wider_mode_is_tightened(self):
        e = _Env(self, t=T0 + 5)
        mfa_mod.get_mfa_token(ITEM)
        self.assertEqual(stat.S_IMODE(os.stat(e.record).st_mode), 0o600)
        os.chmod(e.record, 0o644)
        e.clock.t += P
        mfa_mod.get_mfa_token(ITEM)
        self.assertEqual(stat.S_IMODE(os.stat(e.record).st_mode), 0o600)

    def test_symlinked_record_is_never_followed(self):
        e = _Env(self, t=T0 + 5)
        target = os.path.join(e.dir, "elsewhere")
        with open(target, "w") as fh:
            fh.write("untouched")
        os.symlink(target, e.record)
        mfa_mod.get_mfa_token(ITEM)
        self.assertEqual(open(target).read(), "untouched")
        self.assertEqual(len(e.clock.sleeps), 1)      # unusable record: conservative wait

    def test_unavailable_state_directory_waits_for_the_next_step(self):
        e = _Env(self, t=T0 + 12)
        with mock.patch.object(mfa_mod, "_state_directory", return_value=None):
            mfa_mod.get_mfa_token(ITEM)
        self.assertEqual(len(e.clock.sleeps), 1)
        self.assertAlmostEqual(e.clock.sleeps[0], (P - 12) + mfa_mod.STEP_MARGIN_SECONDS)
        self.assertFalse(os.path.exists(e.record))

    def test_malformed_record_waits_then_is_repaired(self):
        e = _Env(self, t=T0 + 5)
        for bad in (b"{not json", b'{"version": 99, "steps": {}}', b'[1, 2]', b"\xff\xfe"):
            with self.subTest(bad=bad):
                with open(e.record, "wb") as fh:
                    fh.write(bad)
                before = len(e.clock.sleeps)
                mfa_mod.get_mfa_token(ITEM)
                self.assertEqual(len(e.clock.sleeps), before + 1)
                self.assertEqual(json.load(open(e.record))["version"], mfa_mod._STATE_VERSION)

    def test_invalid_entries_are_ignored_and_old_ones_pruned(self):
        e = _Env(self, t=T0 + 5)
        stale = "a" * 32
        with open(e.record, "w") as fh:
            json.dump({"version": 1, "steps": {stale: 1, "short": 5, "b" * 32: "x", "c" * 32: True}}, fh)
        mfa_mod.get_mfa_token(ITEM)
        self.assertEqual(e.clock.sleeps, [])
        self.assertEqual(set(json.load(open(e.record))["steps"]), {mfa_mod._item_key(ITEM)})

    def test_a_future_step_never_waits_longer_than_one_step(self):
        e = _Env(self, t=T0 + 5)
        with open(e.record, "w") as fh:
            json.dump({"version": 1, "steps": {mfa_mod._item_key(ITEM): int(T0 // P) + 1000}}, fh)
        mfa_mod.get_mfa_token(ITEM)
        self.assertEqual(e.clock.sleeps, [mfa_mod.MAX_WAIT_SECONDS])


class ConcurrentProcessesTests(unittest.TestCase):
    """Two real processes, a 1-second TOTP period and a step-numbered fake `op`."""

    def test_two_processes_never_get_codes_from_the_same_step(self):
        with tempfile.TemporaryDirectory() as d:
            runner = textwrap.dedent("""
                import sys, time, types
                sys.dont_write_bytecode = True
                sys.path.insert(0, sys.argv[1])
                for name in ("boto3", "botocore", "botocore.exceptions", "botocore.config"):
                    sys.modules.setdefault(name, types.ModuleType(name))
                import mfa
                mfa.TOTP_PERIOD_SECONDS = 1
                mfa.STEP_MARGIN_SECONDS = 0.05
                mfa.MAX_WAIT_SECONDS = 1.05
                mfa._state_directory = lambda: sys.argv[2]
                mfa._fetch_totp = lambda name: str(int(time.time() // 1))
                print(mfa.get_mfa_token("AmazonCOMMON"))
            """)
            procs = [subprocess.Popen([sys.executable, "-I", "-c", runner, HERE, d],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                     for _ in range(2)]
            codes = [p.communicate(timeout=30)[0].strip() for p in procs]
            self.assertTrue(all(codes), codes)
            self.assertEqual(len(set(codes)), 2, codes)


class MainBackToBackTests(unittest.TestCase):
    """main(): two environments connected back to back, both on source_profile=common."""

    def test_back_to_back_environments_use_two_steps(self):
        e = _Env(self, t=T0 + 1)
        sts_codes = []

        def _sts(config, profile, serial, token):
            sts_codes.append(token)
            return {"AccessKeyId": "x", "SecretAccessKey": "y", "SessionToken": "z",
                    "Expiration": "2099-01-01T00:00:00Z"}
        cfg = mock.MagicMock()
        cfg.has_section.return_value = True
        cfg.has_option.return_value = True
        cfg.get.return_value = "common"
        for env_name in ("alphastg-x", "betaprod-y"):
            e.clock.t += 7
            with mock.patch.object(main_mod, "parse_args",
                                   return_value=Namespace(environment=env_name, force_refresh=True)), \
                    mock.patch.object(main_mod, "config_file_path", return_value=os.path.join(e.dir, "config")), \
                    mock.patch.object(main_mod, "credentials_file_path", return_value=os.path.join(e.dir, "credentials")), \
                    mock.patch.object(main_mod.configparser, "ConfigParser", return_value=cfg), \
                    mock.patch.object(main_mod, "read_aws_config",
                                      return_value={"cluster_name": "c", "region": "r", "mfa_serial": "s"}), \
                    mock.patch.object(main_mod, "is_role_profile", return_value=True), \
                    mock.patch.object(main_mod, "credentials_are_valid", return_value=False), \
                    mock.patch.object(main_mod, "get_temporary_credentials", _sts), \
                    mock.patch.object(main_mod, "configure_aws_credentials", return_value=True), \
                    mock.patch.object(main_mod, "connect_to_cluster", return_value=True):
                self.assertEqual(main_mod.main(), 0)
        self.assertEqual([name for name, _ in e.fetched], [ITEM, ITEM])
        self.assertEqual(len(set(sts_codes)), 2, sts_codes)
        self.assertEqual(len(e.clock.sleeps), 1)


class AccessDeniedReasonTests(unittest.TestCase):
    ACCOUNT, ARN = "123456789012", "arn:aws:iam::123456789012:role/example-role"

    def _describe(self, message, code="AccessDenied"):
        error = {"Code": code}
        if message is not None:
            error["Message"] = message
        out = creds_mod.describe_aws_failure(ClientError(
            {"Error": error, "ResponseMetadata": {"HTTPStatusCode": 403}}, "AssumeRole"))
        self.assertNotIn(self.ACCOUNT, out)
        self.assertNotIn("arn:", out)
        return out

    def test_reasons(self):
        cases = (
            ("MultiFactorAuthentication failed with invalid MFA one time pass code. ", "mfa_code_rejected"),
            (f"User: arn:aws:iam::{self.ACCOUNT}:user/x is not authorized to perform: sts:AssumeRole "
             f"on resource: {self.ARN}", "not_authorized"),
            (f"User: arn:aws:iam::{self.ACCOUNT}:user/x is not authorized to perform: sts:AssumeRole "
             f"on resource: {self.ARN} with an explicit deny in an identity-based policy", "explicit_deny"),
            ("Something else entirely", "unclassified"),
            ("", "unavailable"),
            (None, "unavailable"),
            (12345, "unavailable"),
        )
        for message, reason in cases:
            with self.subTest(reason=reason, message=str(message)[:30]):
                self.assertEqual(self._describe(message),
                                 f"ClientError code=AccessDenied operation=AssumeRole http=403 reason={reason}")

    def test_message_text_is_never_quoted(self):
        out = self._describe("SECRET-SENTINEL MultiFactorAuthentication failed " + self.ARN)
        self.assertNotIn("SENTINEL", out)
        self.assertTrue(out.endswith("reason=mfa_code_rejected"))

    def test_only_the_head_of_a_huge_message_is_scanned(self):
        self.assertTrue(self._describe("x" * 10_000_000 + " one time pass code").endswith("reason=unclassified"))

    def test_other_codes_get_no_reason(self):
        out = self._describe("MultiFactorAuthentication failed", code="ExpiredToken")
        self.assertEqual(out, "ClientError code=ExpiredToken operation=AssumeRole http=403")


if __name__ == "__main__":
    unittest.main()
