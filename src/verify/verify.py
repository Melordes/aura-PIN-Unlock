#!/usr/bin/python3
"""PAM pinauth verifier. Exit 0 = accept, non-zero = reject. Never print the PIN."""
from __future__ import annotations

import os
import pwd
import stat
import sys
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
for _candidate in (_SCRIPT_DIR, _SCRIPT_DIR.parent):
    if (_candidate / "pinauth" / "common.py").is_file():
        if str(_candidate) not in sys.path:
            sys.path.insert(0, str(_candidate))
        break

from pinauth.common import (  # noqa: E402
    USERS_DIR,
    authentication_lock,
    clear_failures,
    ensure_store_dirs,
    is_locked,
    load_config,
    record_failure,
    record_needs_rehash,
    rehash_pin_file,
    safe_user_component,
    verify_pin_record,
)

MAX_PIN_BYTES = 256
MAX_RECORD_BYTES = 4096


def privileged_context_ok() -> bool:
    """Accept authentication only through the fixed setuid helper."""
    return (
        os.getuid() == 0
        and os.geteuid() == 0
        and os.environ.get("PINAUTH_PRIVILEGED_HELPER") == "1"
    )


def fail(msg: str = "", code: int = 1) -> int:
    if msg and os.geteuid() != 0 and os.environ.get("PINAUTH_DEBUG"):
        print(msg, file=sys.stderr)
    return code


def read_pin() -> str:
    data = sys.stdin.buffer.read(MAX_PIN_BYTES + 1)
    if len(data) > MAX_PIN_BYTES:
        return ""
    try:
        return data.decode("utf-8", errors="strict").rstrip("\n\r")
    except Exception:
        return ""


def main() -> int:
    if not privileged_context_ok():
        return fail("privileged helper required", 1)

    cfg = load_config()
    user = os.environ.get("PAM_USER") or os.environ.get("USER") or ""
    try:
        user = safe_user_component(user)
        account = pwd.getpwnam(user)
    except (KeyError, ValueError):
        return fail("no user", 1)
    if account.pw_name != user:
        return fail("invalid user", 1)
    if user == "root" and int(cfg.get("DENY_ROOT", 1)):
        return fail("root denied", 1)

    try:
        ensure_store_dirs()
    except OSError:
        return fail("unsafe store directories", 1)

    user_file = USERS_DIR / user
    try:
        file_stat = user_file.lstat()
    except OSError:
        return fail("not enrolled", 1)
    if (
        not stat.S_ISREG(file_stat.st_mode)
        or file_stat.st_uid != 0
        or stat.S_IMODE(file_stat.st_mode) != 0o600
    ):
        return fail("unsafe enrollment file", 1)

    pin = read_pin()
    with authentication_lock(user):
        locked, remaining = is_locked(user, cfg)
        if locked:
            return fail(f"locked {remaining}s", 1)

        if not pin:
            return fail("empty", 1)

        if int(cfg.get("PIN_DIGITS_ONLY", 1)) and not pin.isdigit():
            # This may be the account password in a PAM stack with fallback.
            # In PIN-only mode every non-empty attempt consumes the budget.
            if not int(cfg.get("ALLOW_PASSWORD_FALLBACK", 1)):
                record_failure(user, cfg)
            return fail("non-digit", 1)

        if int(cfg.get("ALLOW_VARIABLE_LENGTH", 0)):
            lo = int(cfg.get("PIN_MIN_LENGTH", 6))
            hi = int(cfg.get("PIN_MAX_LENGTH", 12))
            if not (lo <= len(pin) <= hi):
                if not int(cfg.get("ALLOW_PASSWORD_FALLBACK", 1)):
                    record_failure(user, cfg)
                return fail("bad length", 1)
        elif len(pin) != int(cfg.get("PIN_LENGTH", 6)):
            if not int(cfg.get("ALLOW_PASSWORD_FALLBACK", 1)):
                record_failure(user, cfg)
            return fail("bad length", 1)

        try:
            fd = os.open(user_file, os.O_RDONLY | os.O_NOFOLLOW)
            opened_stat = os.fstat(fd)
            if (
                opened_stat.st_dev != file_stat.st_dev
                or opened_stat.st_ino != file_stat.st_ino
                or not stat.S_ISREG(opened_stat.st_mode)
                or opened_stat.st_uid != 0
                or stat.S_IMODE(opened_stat.st_mode) != 0o600
            ):
                os.close(fd)
                return fail("enrollment file changed", 1)
            with os.fdopen(fd, "r", encoding="utf-8") as stream:
                record = stream.read(MAX_RECORD_BYTES + 1).strip()
            if len(record.encode("utf-8")) > MAX_RECORD_BYTES:
                return fail("record too large", 1)
        except (OSError, UnicodeError):
            return fail("read error", 1)

        if not verify_pin_record(pin, record):
            record_failure(user, cfg)
            return fail("mismatch", 1)

        clear_failures(user)

        # Transparent upgrade of outdated hashes after successful auth
        if int(cfg.get("REHASH_ON_LOGIN", 1)) and record_needs_rehash(record, cfg):
            try:
                rehash_pin_file(user, pin, cfg)
            except Exception:
                # Authentication succeeded; an unavailable rehash must not
                # create a denial of service or disclose internals to PAM.
                pass

    return 0


if __name__ == "__main__":
    sys.exit(main())
