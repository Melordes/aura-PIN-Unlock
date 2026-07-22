#!/usr/bin/env python3
"""Security unit tests for pinauth (no root required)."""
from __future__ import annotations

import getpass
import importlib.util
import json
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pinauth.common import (  # noqa: E402
    clear_failures,
    effective_kdf,
    hash_pin,
    is_locked,
    is_weak_pin,
    pin_equals_password,
    load_config,
    record_failure,
    record_needs_rehash,
    safe_user_component,
    validate_pin,
    verify_pin_record,
)
from pinauth.cli import _pam_service_path  # noqa: E402

VERIFY_SPEC = importlib.util.spec_from_file_location(
    "pinauth_verify_test", ROOT / "src" / "verify" / "verify.py"
)
assert VERIFY_SPEC is not None and VERIFY_SPEC.loader is not None
VERIFY_MODULE = importlib.util.module_from_spec(VERIFY_SPEC)
VERIFY_SPEC.loader.exec_module(VERIFY_MODULE)


class WeakPinTests(unittest.TestCase):
    def test_sequences(self):
        self.assertIsNotNone(is_weak_pin("123456"))
        self.assertIsNotNone(is_weak_pin("000000"))
        self.assertIsNotNone(is_weak_pin("654321"))
        self.assertIsNotNone(is_weak_pin("121212"))
        self.assertIsNotNone(is_weak_pin("1999"))

    def test_strongish(self):
        # not claiming cryptographic strength — just not in weak list
        self.assertIsNone(is_weak_pin("847291"))
        self.assertIsNone(is_weak_pin("390584"))


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {
            "KDF": "pbkdf2_sha256",
            "PBKDF2_ITERATIONS": 10000,  # fast for tests
            "ARGON2_TIME_COST": 1,
            "ARGON2_MEMORY_KIB": 8,
            "ARGON2_PARALLELISM": 1,
            "PIN_LENGTH": 6,
            "PIN_DIGITS_ONLY": 1,
        }

    def test_pbkdf2_roundtrip(self):
        pin = "847291"
        rec = hash_pin(pin, self.cfg)
        self.assertTrue(rec.startswith("pbkdf2_sha256$"))
        self.assertTrue(verify_pin_record(pin, rec))
        self.assertFalse(verify_pin_record("000000", rec))

    def test_argon2_if_available(self):
        from pinauth.common import argon2_available

        if not argon2_available():
            self.skipTest("argon2-cffi not installed")
        cfg = dict(self.cfg, KDF="argon2id")
        pin = "847291"
        rec = hash_pin(pin, cfg)
        self.assertTrue(rec.startswith("argon2id$"))
        self.assertTrue(verify_pin_record(pin, rec))
        self.assertFalse(verify_pin_record("111111", rec))

    def test_rehash_needed(self):
        rec = hash_pin("847291", self.cfg)
        strong = dict(self.cfg, PBKDF2_ITERATIONS=600000)
        self.assertTrue(record_needs_rehash(rec, strong))

    def test_argon2_missing_fails_closed(self):
        from pinauth.common import argon2_available

        cfg = {"KDF": "argon2id"}
        if not argon2_available():
            self.assertEqual(effective_kdf(cfg), "argon2id")
            with self.assertRaises(RuntimeError):
                hash_pin("847291", cfg)

    def test_rejects_resource_exhaustion_records(self):
        huge_pbkdf = "pbkdf2_sha256$10000001$" + ("00" * 16) + "$" + ("00" * 32)
        huge_argon = (
            "argon2id$v=19$m=1048577,t=3,p=1$"
            "MDAwMDAwMDAwMDAwMDAwMA==$MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
        )
        self.assertFalse(verify_pin_record("847291", huge_pbkdf))
        self.assertFalse(verify_pin_record("847291", huge_argon))


class ValidateTests(unittest.TestCase):
    def test_length(self):
        cfg = {"PIN_LENGTH": 6, "PIN_DIGITS_ONLY": 1, "ALLOW_VARIABLE_LENGTH": 0}
        self.assertIsNone(validate_pin("123456", cfg))
        self.assertIsNotNone(validate_pin("12345", cfg))
        self.assertIsNotNone(validate_pin("12ab56", cfg))

    def test_safe_user_component_rejects_traversal(self):
        for value in ("", ".", "..", "../root", "user/name", "bad\x00name"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    safe_user_component(value)

    def test_pam_service_rejects_path_traversal(self):
        with self.assertRaises(ValueError):
            _pam_service_path("../../etc/shadow")

    def test_invalid_config_falls_back_to_secure_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config"
            path.write_text(
                "ARGON2_MEMORY_KIB=999999999\n"
                "MAX_FAILURES=0\n"
                "KDF=unknown\n",
                encoding="utf-8",
            )
            cfg = load_config(path)
            self.assertEqual(cfg["ARGON2_MEMORY_KIB"], 65536)
            self.assertEqual(cfg["MAX_FAILURES"], 5)
            self.assertEqual(cfg["KDF"], "argon2id")


class PasswordEqualTests(unittest.TestCase):
    def test_equal(self):
        self.assertTrue(pin_equals_password("123456", "123456"))
        self.assertFalse(pin_equals_password("123456", "1234567"))
        self.assertFalse(pin_equals_password("123456", "654321"))


class PrivilegedHelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("gcc") or shutil.which("cc")
        if compiler is None:
            raise unittest.SkipTest("C compiler not installed")

        cls.tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp.name)
        cls.probe = tmp / "probe.py"
        cls.probe.write_text(
            "import json, os\nprint(json.dumps(dict(os.environ), sort_keys=True))\n",
            encoding="utf-8",
        )
        cls.helper = tmp / "verify-helper"
        subprocess.run(
            [
                compiler,
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-D_GNU_SOURCE",
                "-DPINAUTH_TESTING",
                f'-DPINAUTH_VERIFY="{cls.probe}"',
                f'-DPINAUTH_PACKAGE_INIT="{cls.probe}"',
                f'-DPINAUTH_PACKAGE_COMMON="{cls.probe}"',
                str(ROOT / "src" / "helper" / "pinauth_verify_helper.c"),
                "-o",
                str(cls.helper),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        current = pwd.getpwuid(os.getuid()).pw_name
        cls.target_user = "nobody" if current == "root" else current
        try:
            pwd.getpwnam(cls.target_user)
        except KeyError:
            cls.target_user = getpass.getuser()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_helper_scrubs_untrusted_environment(self):
        env = {
            **os.environ,
            "PAM_USER": self.target_user,
            "PINAUTH_CONFIG_DIR": "/tmp/attacker-config",
            "PINAUTH_FAIL_DIR": "/tmp/attacker-fail",
            "PINAUTH_ALLOW_TEST_OVERRIDES": "1",
            "PYTHONPATH": "/tmp/attacker-python",
            "PYTHONINSPECT": "1",
        }
        result = subprocess.run(
            [str(self.helper)],
            input="847291\n",
            text=True,
            capture_output=True,
            env=env,
            check=True,
        )
        child_env = json.loads(result.stdout)
        self.assertEqual(child_env["PAM_USER"], self.target_user)
        self.assertEqual(child_env["PINAUTH_PRIVILEGED_HELPER"], "1")
        self.assertEqual(child_env["PATH"], "/usr/bin:/bin")
        for key in (
            "PINAUTH_CONFIG_DIR",
            "PINAUTH_FAIL_DIR",
            "PINAUTH_ALLOW_TEST_OVERRIDES",
            "PYTHONPATH",
            "PYTHONINSPECT",
        ):
            self.assertNotIn(key, child_env)

    def test_helper_rejects_invalid_user(self):
        result = subprocess.run(
            [str(self.helper)],
            input="847291\n",
            text=True,
            capture_output=True,
            env={**os.environ, "PAM_USER": "../../root"},
            check=False,
        )
        self.assertEqual(result.returncode, 126)

    def test_python_verifier_requires_privileged_helper(self):
        original_uid = VERIFY_MODULE.os.getuid
        original_euid = VERIFY_MODULE.os.geteuid
        original_marker = VERIFY_MODULE.os.environ.get("PINAUTH_PRIVILEGED_HELPER")
        try:
            VERIFY_MODULE.os.getuid = lambda: 1000
            VERIFY_MODULE.os.geteuid = lambda: 1000
            VERIFY_MODULE.os.environ.pop("PINAUTH_PRIVILEGED_HELPER", None)
            self.assertFalse(VERIFY_MODULE.privileged_context_ok())

            VERIFY_MODULE.os.getuid = lambda: 0
            VERIFY_MODULE.os.geteuid = lambda: 0
            VERIFY_MODULE.os.environ["PINAUTH_PRIVILEGED_HELPER"] = "1"
            self.assertTrue(VERIFY_MODULE.privileged_context_ok())
        finally:
            VERIFY_MODULE.os.getuid = original_uid
            VERIFY_MODULE.os.geteuid = original_euid
            if original_marker is None:
                VERIFY_MODULE.os.environ.pop("PINAUTH_PRIVILEGED_HELPER", None)
            else:
                VERIFY_MODULE.os.environ["PINAUTH_PRIVILEGED_HELPER"] = original_marker


class LockoutTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["PINAUTH_ALLOW_TEST_OVERRIDES"] = "1"
        os.environ["PINAUTH_FAIL_DIR"] = self.tmp.name
        # reload module paths
        import importlib
        import pinauth.common as common

        importlib.reload(common)
        self.common = common
        self.cfg = {
            "MAX_FAILURES": 3,
            "LOCKOUT_SECONDS": 60,
            "PROGRESSIVE_LOCKOUT": 1,
            "MAX_LOCKOUT_SECONDS": 3600,
        }

    def tearDown(self):
        self.tmp.cleanup()
        os.environ.pop("PINAUTH_FAIL_DIR", None)
        os.environ.pop("PINAUTH_ALLOW_TEST_OVERRIDES", None)

    def test_lockout_after_max(self):
        u = "testuser"
        for _ in range(3):
            self.common.record_failure(u, self.cfg)
        locked, remaining = self.common.is_locked(u, self.cfg)
        self.assertTrue(locked)
        self.assertGreater(remaining, 0)
        self.common.clear_failures(u)
        locked, _ = self.common.is_locked(u, self.cfg)
        self.assertFalse(locked)

    def test_concurrent_failure_updates_are_not_lost(self):
        user = "concurrent-user"
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda _: self.common.record_failure(user, self.cfg), range(20)))
        count, _ts, _events = self.common._read_fail(user)
        self.assertEqual(count, 20)


if __name__ == "__main__":
    unittest.main()
