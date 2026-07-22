#!/usr/bin/env python3
"""pinauth CLI — enroll PIN, enable PAM, harden, doctor, config."""
from __future__ import annotations

import argparse
import getpass
import os
import pwd
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from pinauth import __version__
from pinauth.common import (
    BACKUP_DIR,
    CONFIG_PATH,
    FAIL_DIR,
    FAILLOCK_CONF,
    HARDENING_FLOOR,
    SECURE_DEFAULTS,
    USERS_DIR,
    user_is_enrolled,
    VERIFY_PATH,
    atomic_write_text,
    argon2_available,
    check_store_permissions,
    clear_failures,
    effective_kdf,
    ensure_store_dirs,
    hash_pin,
    is_weak_pin,
    load_config,
    pin_equals_password,
    parse_config_value,
    record_needs_rehash,
    safe_user_component,
    validate_pin,
    write_pin_record,
    write_config_value,
    write_faillock_conf,
    write_secure_config,
)

TARGETS: dict[str, list[str]] = {
    "plasma": ["plasmalogin", "kde"],
    "plasmalogin": ["plasmalogin"],
    "kde": ["kde"],
    "sddm": ["sddm"],
    "gdm": ["gdm", "gdm-password"],
    "lightdm": ["lightdm"],
    "login": ["login"],
}

FORBIDDEN_SERVICES = {
    "sudo",
    "su",
    "polkit-1",
    "sshd",
    "ssh",
    "passwd",
    "chpasswd",
    "system-auth",
    "system-login",
    "common-auth",
}


def require_root() -> None:
    if os.geteuid() != 0:
        print("Run as root: sudo pinauth ...", file=sys.stderr)
        sys.exit(1)


def validate_system_user(user: str) -> str:
    try:
        safe_user_component(user)
        account = pwd.getpwnam(user)
    except (KeyError, ValueError) as exc:
        raise ValueError(f"Unknown or invalid user: {user!r}") from exc
    if account.pw_name != user:
        raise ValueError(f"Non-canonical user name: {user!r}")
    return user


def _pam_service_path(service: str, *, must_exist: bool = True) -> Path:
    if (
        not service
        or service in {".", ".."}
        or len(service) > 64
        or any(not (ch.isascii() and (ch.isalnum() or ch in "._-")) for ch in service)
    ):
        raise ValueError(f"Invalid PAM service name: {service!r}")
    path = Path("/etc/pam.d") / service
    if must_exist:
        try:
            info = path.lstat()
        except OSError as exc:
            raise ValueError(f"PAM service does not exist: {service}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Refusing non-regular PAM service: {service}")
    return path


def _read_pin_file(path_text: str) -> str:
    """Read a GUI handoff file without allowing root file reads or symlinks."""
    path = Path(path_text)
    try:
        expected_uid = int(os.environ.get("PKEXEC_UID") or os.environ.get("SUDO_UID") or os.getuid())
        info = path.lstat()
    except (OSError, ValueError) as exc:
        raise ValueError("Could not inspect PIN handoff file") from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != expected_uid
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_size > 1024
    ):
        raise ValueError("Unsafe PIN handoff file")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            data = stream.read(1025)
        if len(data.encode("utf-8")) > 1024:
            raise ValueError("PIN handoff file is too large")
        return data.rstrip("\r\n")
    except (OSError, UnicodeError) as exc:
        raise ValueError("Could not read PIN handoff file") from exc
    finally:
        try:
            current = path.lstat()
            if current.st_dev == info.st_dev and current.st_ino == info.st_ino:
                path.unlink()
        except OSError:
            pass


def _config_keys_set_in_file(path: Path | None = None) -> set[str]:
    """Keys explicitly present in the config file (not just defaults)."""
    p = path or CONFIG_PATH
    keys: set[str] = set()
    if not p.exists():
        return keys
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        keys.add(line.split("=", 1)[0].strip())
    return keys


def cmd_status(user: str) -> int:
    cfg = load_config()
    enrolled = user_is_enrolled(user)
    print(f"pinauth {__version__}")
    print(f"User:     {user}")
    if enrolled is None:
        print("Enrolled: unknown (need admin, or run: sudo pinauth harden)")
    else:
        print(f"Enrolled: {'yes' if enrolled else 'no'}")
    if int(cfg.get("ALLOW_VARIABLE_LENGTH", 0)):
        print(f"Length:   {cfg['PIN_MIN_LENGTH']}–{cfg['PIN_MAX_LENGTH']}")
    else:
        print(f"Length:   {cfg['PIN_LENGTH']} (exact)")
    print(f"KDF:      {cfg.get('KDF')} (effective: {effective_kdf(cfg)})")
    if str(cfg.get("KDF")).lower().startswith("argon") and not argon2_available():
        print("          (argon2-cffi missing → new enrollment is disabled; no silent downgrade)")
    print(
        f"Lockout:  {cfg['MAX_FAILURES']} fails → {cfg['LOCKOUT_SECONDS']}s "
        f"(progressive={cfg.get('PROGRESSIVE_LOCKOUT')}, cap={cfg.get('MAX_LOCKOUT_SECONDS')}s)"
    )
    print(f"Fallback: password={'yes' if int(cfg.get('ALLOW_PASSWORD_FALLBACK', 1)) else 'no'}")
    print(f"Weak PIN: reject={'yes' if int(cfg.get('REJECT_WEAK_PINS', 1)) else 'no'}")
    print(f"PIN=pass: reject={'yes' if int(cfg.get('REJECT_PIN_EQUALS_PASSWORD', 1)) else 'no'}")
    print("sudo:     never uses PIN (by design)")
    fail = FAIL_DIR / f"{user}.fail"
    if fail.exists():
        print(f"Failures: {fail.read_text(encoding='utf-8').strip()}")
    enabled = _detect_enabled_services()
    print(
        f"PAM:      {', '.join(enabled) if enabled else '(none enabled yet — run pinauth enable)'}"
    )
    return 0


def cmd_set(
    user: str,
    pin: str | None,
    force_weak: bool,
    skip_password_check: bool,
) -> int:
    require_root()
    cfg = load_config()
    ensure_store_dirs()
    if pin is None:
        label = (
            f"{cfg['PIN_LENGTH']}-digit"
            if not int(cfg.get("ALLOW_VARIABLE_LENGTH", 0))
            else "new"
        )
        pin1 = getpass.getpass(f"New {label} PIN for {user}: ")
        pin2 = getpass.getpass("Confirm PIN: ")
        if pin1 != pin2:
            print("PINs do not match", file=sys.stderr)
            return 1
        pin = pin1

    err = validate_pin(pin, cfg)
    if err:
        print(err, file=sys.stderr)
        return 1

    if int(cfg.get("REJECT_WEAK_PINS", 1)):
        weak = is_weak_pin(pin)
        if weak and not force_weak:
            print(f"Weak PIN rejected: {weak}", file=sys.stderr)
            print("Re-run with --force-weak to override (not recommended).", file=sys.stderr)
            return 1
        if weak and force_weak:
            print(f"Warning: {weak}", file=sys.stderr)

    if int(cfg.get("REJECT_PIN_EQUALS_PASSWORD", 1)) and not skip_password_check:
        print(
            "To ensure the PIN is not your account password, enter the account password once."
        )
        print("(Leave empty to skip this check — not recommended.)")
        try:
            pw = getpass.getpass(f"Account password for {user} (optional check): ")
        except Exception:
            pw = ""
        if pw and pin_equals_password(pin, pw):
            print(
                "Refusing: PIN equals account password. Choose a different PIN.",
                file=sys.stderr,
            )
            return 1
        if not pw:
            print("Warning: skipped PIN≠password check.", file=sys.stderr)

    try:
        record = hash_pin(pin, cfg)
    except Exception as e:
        print(str(e), file=sys.stderr)
        return 1

    path = USERS_DIR / user
    write_pin_record(user, record)
    try:
        os.chown(path, 0, 0)
    except OSError:
        pass
    clear_failures(user)
    print(f"PIN enrolled for {user} (KDF={effective_kdf(cfg)}).")
    print("Account password was not changed.")
    return 0


def cmd_remove(user: str) -> int:
    require_root()
    path = USERS_DIR / user
    if path.exists():
        path.unlink()
        print(f"PIN removed for {user}. Password login still works.")
    else:
        print(f"No PIN enrolled for {user}.")
    clear_failures(user)
    return 0


def cmd_test(user: str) -> int:
    path = USERS_DIR / user
    if not path.is_file():
        print("Not enrolled", file=sys.stderr)
        return 1
    # Prefer stdin when piped (GUI); getpass when interactive TTY
    if sys.stdin.isatty():
        pin = getpass.getpass("PIN to test: ")
    else:
        pin = sys.stdin.read().strip().splitlines()[0] if not sys.stdin.closed else ""
        if not pin:
            print("No PIN on stdin", file=sys.stderr)
            return 1
    env = os.environ.copy()
    env["PAM_USER"] = user
    verify = (
        VERIFY_PATH
        if VERIFY_PATH.exists()
        else Path(__file__).resolve().parents[1] / "verify" / "verify.py"
    )
    r = subprocess.run(
        [sys.executable, str(verify)] if str(verify).endswith(".py") else [str(verify)],
        input=pin + "\n",
        text=True,
        env=env,
    )
    print("OK" if r.returncode == 0 else "FAIL")
    return r.returncode


def cmd_unlock(user: str) -> int:
    require_root()
    clear_failures(user)
    subprocess.run(
        ["faillock", "--user", user, "--reset"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    print(f"Lockout cleared for {user}.")
    return 0


def cmd_config_show() -> int:
    cfg = load_config()
    print(f"# effective config (file: {CONFIG_PATH})")
    for k in SECURE_DEFAULTS:
        print(f"{k}={cfg.get(k)}")
    print(f"# effective_kdf={effective_kdf(cfg)}")
    print(f"# argon2_available={argon2_available()}")
    return 0


def cmd_config_set(pair: str) -> int:
    require_root()
    if "=" not in pair:
        print("Use KEY=VALUE", file=sys.stderr)
        return 1
    k, v = pair.split("=", 1)
    k, v = k.strip(), v.strip()
    if k not in SECURE_DEFAULTS:
        print(f"Unknown key: {k}", file=sys.stderr)
        print("Known:", ", ".join(SECURE_DEFAULTS), file=sys.stderr)
        return 1
    try:
        parsed = parse_config_value(k, v)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if k == "ALLOW_PASSWORD_FALLBACK" and parsed == 0:
        print(
            "Warning: PIN-only mode can lock you out of the GUI. Keep a root TTY ready.",
            file=sys.stderr,
        )
    write_config_value(k, str(parsed))
    print(f"Set {k}={parsed} in {CONFIG_PATH}")
    return 0


def cmd_harden(
    apply_faillock: bool,
    pin_only: bool,
    force_config: bool,
    strict: bool,
) -> int:
    """Apply secure defaults + optional faillock sync.

    Does not overwrite existing personal overrides (e.g. shorter lockout)
    unless --force-config or --strict is used.
    """
    require_root()
    ensure_store_dirs()
    print(f"pinauth harden {__version__}")
    print("=" * 48)

    # 1) Secure config
    path = write_secure_config(force=force_config)
    if force_config:
        print(f"  [OK]   Wrote secure defaults → {path}")
    else:
        print(f"  [OK]   Merged missing keys into {path} (kept your existing values)")

    cfg = load_config()
    # Floors: warn by default; only raise values with --strict
    for key, floor in HARDENING_FLOOR.items():
        cur = cfg.get(key)
        if isinstance(cur, int) and cur < floor:
            if strict:
                write_config_value(key, str(floor))
                print(f"  [OK]   Raised {key}: {cur} → {floor} (--strict)")
                cfg[key] = floor
            else:
                print(
                    f"  [INFO] {key}={cur} is below package recommendation ({floor}); "
                    f"kept (use --strict to enforce)"
                )

    if pin_only:
        write_config_value("ALLOW_PASSWORD_FALLBACK", "0")
        print("  [OK]   ALLOW_PASSWORD_FALLBACK=0 (PIN-only)")
        print("  [WARN] Keep a root session open until you verify unlock works")
        cfg["ALLOW_PASSWORD_FALLBACK"] = 0
    else:
        print("  [INFO] Password fallback left as configured (recovery-friendly)")

    # Prefer argon2id when available
    if argon2_available():
        if str(cfg.get("KDF", "")).lower() != "argon2id":
            write_config_value("KDF", "argon2id")
            print("  [OK]   KDF=argon2id")
        else:
            print("  [OK]   KDF=argon2id")
    else:
        write_config_value("KDF", "pbkdf2_sha256")
        write_config_value("PBKDF2_ITERATIONS", str(max(int(cfg.get("PBKDF2_ITERATIONS", 0)), 600000)))
        print("  [WARN] argon2-cffi not installed — using pbkdf2_sha256 @ 600k+")
        print("         Install: pacman -S python-argon2-cffi  then re-run harden + pinauth set")

    # Permissions
    ensure_store_dirs()
    for issue in check_store_permissions():
        print(f"  [WARN] {issue}")
    else:
        # always fix what we can
        pass
    # re-chmod
    try:
        # 0711: desktop user can detect own enrollment; hashes stay 0600 root-only
        USERS_DIR.chmod(0o711)
        FAIL_DIR.chmod(0o700)
        for p in USERS_DIR.glob("*"):
            if p.is_file():
                p.chmod(0o600)
        print("  [OK]   Store permissions enforced (users 0711, faillock 0700, hashes 0600)")
    except OSError as e:
        print(f"  [WARN] Could not fix permissions: {e}")

    # faillock
    if apply_faillock or int(cfg.get("SYNC_FAILLOCK", 1)):
        try:
            # Keep faillock unlock aligned with *this machine's* LOCKOUT_SECONDS
            # (personal override), not always the package 900s default.
            cfg_fl = dict(cfg)
            cfg_fl["FAILLOCK_DENY"] = int(cfg.get("FAILLOCK_DENY", cfg.get("MAX_FAILURES", 5)))
            cfg_fl["FAILLOCK_FAIL_INTERVAL"] = int(
                cfg.get("FAILLOCK_FAIL_INTERVAL", cfg.get("LOCKOUT_SECONDS", 900))
            )
            cfg_fl["FAILLOCK_UNLOCK_TIME"] = int(
                cfg.get("FAILLOCK_UNLOCK_TIME", cfg.get("LOCKOUT_SECONDS", 900))
            )
            # If user shortened lockout, prefer that for faillock unless they set FAILLOCK_* explicitly
            if "FAILLOCK_UNLOCK_TIME" not in _config_keys_set_in_file():
                cfg_fl["FAILLOCK_UNLOCK_TIME"] = int(cfg.get("LOCKOUT_SECONDS", 900))
            if "FAILLOCK_FAIL_INTERVAL" not in _config_keys_set_in_file():
                cfg_fl["FAILLOCK_FAIL_INTERVAL"] = int(cfg.get("LOCKOUT_SECONDS", 900))
            dest = write_faillock_conf(cfg_fl)
            print(f"  [OK]   Synced pam_faillock → {dest}")
            print(
                f"         deny={cfg_fl['FAILLOCK_DENY']} "
                f"unlock_time={cfg_fl['FAILLOCK_UNLOCK_TIME']}s"
            )
        except OSError as e:
            print(f"  [WARN] Could not write faillock.conf: {e}")

    # Forbidden PAM scan
    bad = []
    for name in sorted(FORBIDDEN_SERVICES):
        p = Path(f"/etc/pam.d/{name}")
        if p.is_file() and "pam_pinauth.so" in p.read_text(encoding="utf-8", errors="replace"):
            bad.append(name)
    if bad:
        print(f"  [WARN] pam_pinauth found in forbidden services: {', '.join(bad)}")
        print("         Run: sudo pinauth disable --service <name> for each")
    else:
        print("  [OK]   No pinauth in sudo/su/sshd/polkit stacks")

    print("=" * 48)
    print("Next:")
    print("  1) sudo pinauth set -u $USER     # re-enroll so hash uses current KDF")
    print("  2) sudo pinauth enable --target plasma   # if not already")
    print("  3) sudo pinauth doctor -u $USER")
    if not argon2_available():
        print("  4) sudo pacman -S python-argon2-cffi && sudo pinauth harden && sudo pinauth set -u $USER")
    return 0


def _detect_enabled_services() -> list[str]:
    found = []
    for svc in sorted({s for lst in TARGETS.values() for s in lst}):
        p = Path(f"/etc/pam.d/{svc}")
        if p.is_file() and "pam_pinauth.so" in p.read_text(encoding="utf-8", errors="replace"):
            found.append(svc)
    return found


def _backup_pam(service: str) -> Path:
    src = _pam_service_path(service)
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    dst = BACKUP_DIR / f"{service}.bak"
    if src.exists() and not dst.exists():
        shutil.copy2(src, dst)
    return dst


def _inject_pinauth(service: str, allow_fallback: bool) -> int:
    if service in FORBIDDEN_SERVICES:
        print(f"Refusing to modify forbidden service: {service}", file=sys.stderr)
        return 1
    try:
        pam = _pam_service_path(service)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    text = pam.read_text(encoding="utf-8", errors="replace")
    if "pam_pinauth.so" in text:
        print(f"{service}: already has pam_pinauth.so")
        return 0

    _backup_pam(service)
    control = "sufficient" if allow_fallback else "required"
    prompt = load_config().get("PROMPT", "PIN:")
    # Escape spaces in prompt for pam args
    prompt_arg = str(prompt).replace(" ", "\\040") if " " in str(prompt) else str(prompt)
    block = (
        f"\n# --- pinauth (managed; pinauth disable --service {service}) ---\n"
        f"auth        {control}    pam_pinauth.so prompt={prompt_arg}\n"
        f"# --- end pinauth ---\n"
    )

    lines = text.splitlines(keepends=True)
    out: list[str] = []
    inserted = False
    for line in lines:
        out.append(line)
        if not inserted and "pam_faillock.so" in line and "preauth" in line:
            out.append(block)
            inserted = True
    if not inserted:
        head: list[str] = []
        rest = list(lines)
        while rest and (rest[0].startswith("#") or rest[0].strip() == ""):
            head.append(rest.pop(0))
        out = head + [block] + rest

    atomic_write_text(pam, "".join(out), stat.S_IMODE(pam.stat().st_mode))
    print(f"{service}: enabled pam_pinauth.so ({control})")
    return 0


def _remove_pinauth(service: str) -> int:
    try:
        pam = _pam_service_path(service)
    except ValueError:
        return 0
    text = pam.read_text(encoding="utf-8", errors="replace")
    if "pam_pinauth.so" not in text:
        print(f"{service}: not enabled")
        return 0
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    skip = False
    for line in lines:
        if "--- pinauth" in line and "managed" in line:
            skip = True
            continue
        if skip and "--- end pinauth" in line:
            skip = False
            continue
        if skip:
            continue
        if "pam_pinauth.so" in line:
            continue
        out.append(line)
    atomic_write_text(pam, "".join(out), stat.S_IMODE(pam.stat().st_mode))
    print(f"{service}: removed pam_pinauth.so")
    return 0


def cmd_enable(target: str | None, service: str | None, pin_only: bool) -> int:
    require_root()
    cfg = load_config()
    if pin_only:
        allow_fallback = False
        print("Enabling with PIN-only (required) — password fallback disabled for these stacks.")
    else:
        allow_fallback = bool(int(cfg.get("ALLOW_PASSWORD_FALLBACK", 1)))
    services: list[str] = []
    if service:
        services = [service]
    elif target:
        if target not in TARGETS:
            print(f"Unknown target: {target}", file=sys.stderr)
            print("Known:", ", ".join(TARGETS), file=sys.stderr)
            return 1
        services = TARGETS[target]
    else:
        print("Specify --target or --service", file=sys.stderr)
        return 1

    rc = 0
    for s in services:
        if s in FORBIDDEN_SERVICES:
            print(f"Refusing {s}", file=sys.stderr)
            rc = 1
            continue
        rc = _inject_pinauth(s, allow_fallback) or rc
    print("Done. Test with: pinauth test -u USER  and Meta+L.")
    return rc


def cmd_disable(target: str | None, service: str | None) -> int:
    require_root()
    services: list[str] = []
    if service:
        services = [service]
    elif target:
        if target not in TARGETS:
            print(f"Unknown target: {target}", file=sys.stderr)
            return 1
        services = TARGETS[target]
    else:
        services = _detect_enabled_services()
        if not services:
            print("Nothing enabled.")
            return 0
    for s in services:
        _remove_pinauth(s)
    return 0


def _luks_present() -> bool | None:
    try:
        r = subprocess.run(
            ["lsblk", "-o", "FSTYPE,TYPE", "-n"],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                cols = line.split()
                if not cols:
                    continue
                joined = " ".join(cols).lower()
                if "crypto_luks" in joined:
                    return True
                if cols[-1].lower() == "crypt":
                    return True

        r2 = subprocess.run(
            ["dmsetup", "ls", "--target", "crypt"],
            capture_output=True,
            text=True,
            check=False,
        )
        if r2.returncode == 0:
            body = r2.stdout.strip()
            if body and "No devices" not in body:
                return True

        ct = Path("/etc/crypttab")
        if ct.is_file():
            try:
                for line in ct.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = line.strip()
                    if s and not s.startswith("#"):
                        return True
            except PermissionError:
                return None
        return False
    except FileNotFoundError:
        return None


def cmd_doctor(user: str) -> int:
    cfg = load_config()
    print(f"pinauth doctor {__version__}")
    print("=" * 48)
    issues = 0

    def ok(msg: str) -> None:
        print(f"  [OK]   {msg}")

    def warn(msg: str) -> None:
        nonlocal issues
        issues += 1
        print(f"  [WARN] {msg}")

    def info(msg: str) -> None:
        print(f"  [INFO] {msg}")

    enrolled = user_is_enrolled(user)
    if enrolled is True:
        ok(f"PIN enrolled for {user}")
        try:
            rec = (USERS_DIR / user).read_text(encoding="utf-8").strip()
            if rec.startswith("argon2id"):
                ok("Hash uses argon2id")
            elif rec.startswith("pbkdf2"):
                warn("Hash uses pbkdf2_sha256 — re-enroll after harden for argon2id (or wait for REHASH_ON_LOGIN)")
                if record_needs_rehash(rec, cfg):
                    warn("Stored hash params are below current policy (will rehash on next good login if REHASH_ON_LOGIN=1)")
            if int(cfg.get("REHASH_ON_LOGIN", 1)):
                ok("REHASH_ON_LOGIN enabled (transparent upgrade after unlock)")
        except PermissionError:
            info("Cannot read hash file (need root for KDF details)")
        except OSError as e:
            info(f"Cannot read hash file: {e}")
    elif enrolled is None:
        info(
            f"Cannot check PIN enrollment for {user} without store search access "
            f"(run: sudo pinauth harden)"
        )
    else:
        warn(f"No PIN enrolled for {user} — run: sudo pinauth set -u {user}")

    if not argon2_available() and str(cfg.get("KDF", "")).lower().startswith("argon"):
        warn("KDF=argon2id but python-argon2-cffi not installed (new enrollment will fail closed)")
        info("Install: pacman -S python-argon2-cffi")
    elif argon2_available():
        ok("argon2-cffi available")

    if int(cfg.get("PIN_LENGTH", 6)) < HARDENING_FLOOR["PIN_LENGTH"] and not int(
        cfg.get("ALLOW_VARIABLE_LENGTH", 0)
    ):
        warn(f"PIN_LENGTH={cfg.get('PIN_LENGTH')} is short; secure default is {HARDENING_FLOOR['PIN_LENGTH']}+")
    else:
        ok(f"PIN length policy: {cfg.get('PIN_LENGTH')}")

    if int(cfg.get("LOCKOUT_SECONDS", 0)) < HARDENING_FLOOR["LOCKOUT_SECONDS"]:
        warn(
            f"LOCKOUT_SECONDS={cfg.get('LOCKOUT_SECONDS')} is short; "
            f"secure default is {SECURE_DEFAULTS['LOCKOUT_SECONDS']}"
        )
    else:
        ok(f"Lockout {cfg.get('MAX_FAILURES')}× → {cfg.get('LOCKOUT_SECONDS')}s")

    if int(cfg.get("PROGRESSIVE_LOCKOUT", 0)):
        ok("Progressive lockout enabled")
    else:
        warn("Progressive lockout disabled")

    if int(cfg.get("REJECT_WEAK_PINS", 1)):
        ok("Weak PIN rejection enabled")
    else:
        warn("REJECT_WEAK_PINS=0")

    if int(cfg.get("REJECT_PIN_EQUALS_PASSWORD", 1)):
        ok("PIN≠password check enabled at enroll")
    else:
        info("REJECT_PIN_EQUALS_PASSWORD=0")

    if int(cfg.get("ALLOW_PASSWORD_FALLBACK", 1)):
        info("Password fallback ON (recovery-friendly; slightly larger attack surface)")
    else:
        ok("Password fallback OFF (PIN-only for enabled services)")

    if int(cfg.get("DENY_ROOT", 1)):
        ok("Root PIN denied")
    else:
        warn("DENY_ROOT=0 — root may use PIN")

    for issue in check_store_permissions():
        warn(issue)
    if not check_store_permissions():
        if USERS_DIR.is_dir():
            ok("Store permissions look OK")

    enabled = _detect_enabled_services()
    if enabled:
        ok(f"PAM enabled on: {', '.join(enabled)}")
    else:
        warn("No PAM services enabled — run: sudo pinauth enable --target plasma")

    forbidden_hit = False
    for name in ("sudo", "su", "sshd", "polkit-1"):
        p = Path(f"/etc/pam.d/{name}")
        if p.is_file() and "pam_pinauth.so" in p.read_text(encoding="utf-8", errors="replace"):
            warn(f"{name} PAM stack includes pam_pinauth.so — remove immediately")
            forbidden_hit = True
    if not forbidden_hit:
        ok("sudo/su/sshd do not use pinauth")

    # faillock presence
    if FAILLOCK_CONF.is_file():
        try:
            fl = FAILLOCK_CONF.read_text(encoding="utf-8", errors="replace")
            if "Managed by pinauth" in fl or "unlock_time" in fl:
                ok(f"faillock.conf present ({FAILLOCK_CONF})")
            else:
                info("faillock.conf exists (not pinauth-managed) — run: pinauth harden")
        except PermissionError:
            info("faillock.conf unreadable without root")
    else:
        info("No faillock.conf — run: sudo pinauth harden")

    luks = _luks_present()
    if luks is True:
        ok("Disk encryption (LUKS/crypt) appears present")
    elif luks is False:
        warn("No LUKS/FDE detected — a stolen disk can offline-attack a short PIN")
        info("pinauth cannot replace full-disk encryption")
    else:
        info("Could not determine disk encryption status (try: sudo pinauth doctor)")

    helper = VERIFY_PATH.with_name("verify-helper")
    try:
        helper_stat = helper.lstat()
        helper_mode = stat.S_IMODE(helper_stat.st_mode)
        if (
            stat.S_ISREG(helper_stat.st_mode)
            and not stat.S_ISLNK(helper_stat.st_mode)
            and helper_stat.st_uid == 0
            and helper_mode == 0o4755
        ):
            ok("Privileged wake-unlock helper is root-owned mode 4755")
        else:
            warn(
                f"{helper} must be a root-owned regular file with mode 4755 "
                f"(found uid={helper_stat.st_uid}, mode={oct(helper_mode)})"
            )
    except OSError:
        warn(f"Privileged wake-unlock helper missing: {helper}; reinstall pinauth")

    try:
        verify_stat = VERIFY_PATH.lstat()
        if (
            not stat.S_ISREG(verify_stat.st_mode)
            or stat.S_ISLNK(verify_stat.st_mode)
            or verify_stat.st_uid != 0
            or stat.S_IMODE(verify_stat.st_mode) & 0o022
        ):
            warn(f"{VERIFY_PATH} must be root-owned and not group/world writable")
        else:
            ok("Verifier ownership and permissions look safe")
    except OSError:
        warn(f"Verifier missing: {VERIFY_PATH}")

    pam_candidates = (
        Path("/usr/lib/security/pam_pinauth.so"),
        Path("/lib/security/pam_pinauth.so"),
    )
    pam_so = next((path for path in pam_candidates if path.is_file()), None)
    if pam_so is not None:
        try:
            if b"verify-helper" in pam_so.read_bytes():
                ok("pam_pinauth.so uses the privileged wake-unlock helper")
            else:
                warn(f"{pam_so} is a stale module that does not use verify-helper; reinstall")
        except OSError:
            warn(f"Could not inspect {pam_so}")
    else:
        warn("pam_pinauth.so not found under /usr/lib/security")

    legacy = [
        path
        for path in (
            Path("/usr/local/lib/pinauth/verify"),
            Path("/usr/local/sbin/pinauth"),
        )
        if path.exists()
    ]
    if legacy:
        warn(
            "Legacy /usr/local prototype files can conflict with this install: "
            + ", ".join(str(path) for path in legacy)
        )

    # Desktop UX
    try:
        from pinauth import desktop as desk

        pst = desk.plasma_status(user)
        if pst["installed"] and pst["safe"]:
            ok("Plasma PIN lock UI installed (numpad)")
        elif pst["installed"] and not pst["safe"]:
            warn("Plasma shell override incomplete (black desktop risk) — run: pinauth plasma install")
        else:
            info("Plasma PIN UI not installed — optional: pinauth plasma install")
        bst = desk.boot_keypad_status(user)
        if bst["autostart"] or bst["autologin_user"]:
            info(
                f"boot-keypad: autostart={'yes' if bst['autostart'] else 'no'} "
                f"autologin={bst['autologin_user'] or 'no'} (convenience, not a secure default)"
            )
    except Exception:
        pass

    print("=" * 48)
    if issues:
        print(f"{issues} warning(s). Fix with: sudo pinauth harden && sudo pinauth set -u {user}")
        print("See docs/SECURITY.md for the threat model.")
        return 1
    print("No warnings. Still: use a strong account password + FDE for full protection.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pinauth",
        description="Local PIN for login/lock — separate from account password",
    )
    p.add_argument("--version", action="version", version=f"pinauth {__version__}")

    user_parent = argparse.ArgumentParser(add_help=False)
    user_parent.add_argument(
        "-u",
        "--user",
        default=os.environ.get("SUDO_USER") or os.environ.get("USER") or "",
        help="Target user (default: invoking user)",
    )

    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", parents=[user_parent], help="Show enrollment and policy")
    sp = sub.add_parser(
        "set",
        parents=[user_parent],
        help="Enroll / change PIN (does not change account password)",
    )
    sp.add_argument("--force-weak", action="store_true", help="Allow weak PINs")
    sp.add_argument(
        "--skip-password-check",
        action="store_true",
        help="Do not ask whether PIN equals account password",
    )
    sp.add_argument("--from-file", dest="from_file", help=argparse.SUPPRESS)
    sub.add_parser("remove", parents=[user_parent], help="Remove PIN enrollment")
    sub.add_parser("test", parents=[user_parent], help="Test PIN verification")
    sub.add_parser("unlock", parents=[user_parent], help="Clear lockout counters for user")

    sc = sub.add_parser("config", help="Show or set config")
    sc_sub = sc.add_subparsers(dest="config_cmd", required=True)
    sc_sub.add_parser("show")
    scs = sc_sub.add_parser("set")
    scs.add_argument("pair", help="KEY=VALUE")

    se = sub.add_parser("enable", help="Opt-in: inject pam_pinauth into PAM services")
    se.add_argument("--target", choices=sorted(TARGETS.keys()))
    se.add_argument("--service", help="Single /etc/pam.d/SERVICE name")
    se.add_argument(
        "--pin-only",
        action="store_true",
        help="Use auth required (no password fallback) for these services",
    )

    sd = sub.add_parser("disable", help="Remove pam_pinauth from PAM services")
    sd.add_argument("--target", choices=sorted(TARGETS.keys()))
    sd.add_argument("--service")

    sh = sub.add_parser(
        "harden",
        help="Apply secure defaults, permissions, faillock sync",
    )
    sh.add_argument(
        "--force-config",
        action="store_true",
        help="Overwrite config with full secure template",
    )
    sh.add_argument(
        "--pin-only",
        action="store_true",
        help="Also set ALLOW_PASSWORD_FALLBACK=0",
    )
    sh.add_argument(
        "--no-faillock",
        action="store_true",
        help="Do not write /etc/security/faillock.conf",
    )
    sh.add_argument(
        "--strict",
        action="store_true",
        help="Enforce hardening floors (e.g. raise short lockouts to recommended minimums)",
    )

    sub.add_parser("doctor", parents=[user_parent], help="Security health check + FDE detection")

    # Desktop UX
    sp_plasma = sub.add_parser(
        "plasma",
        help="Plasma lock-screen PIN UI (numpad) install/uninstall",
    )
    sp_plasma_sub = sp_plasma.add_subparsers(dest="plasma_cmd", required=True)
    sp_plasma_sub.add_parser("status", parents=[user_parent], help="Is PIN lock UI installed?")
    spi = sp_plasma_sub.add_parser(
        "install",
        parents=[user_parent],
        help="Install full shell + PIN keypad UI (safe)",
    )
    spi.add_argument(
        "--pin-length",
        type=int,
        default=None,
        help="PIN dots / auto-submit length (default: from config PIN_LENGTH)",
    )
    spi.add_argument(
        "--pin-screen",
        default="middle",
        help='Which monitor: middle|primary|all|name:DP-2 (default: middle)',
    )
    spi.add_argument(
        "--hint",
        default="Enter PIN on the main monitor",
        help="Text on non-PIN monitors",
    )
    sp_plasma_sub.add_parser(
        "uninstall",
        parents=[user_parent],
        help="Remove user shell override (restore system shell)",
    )

    sp_boot = sub.add_parser(
        "boot-keypad",
        help="Opt-in: autologin + lock so PIN keypad appears after reboot",
    )
    sp_boot_sub = sp_boot.add_subparsers(dest="boot_cmd", required=True)
    sp_boot_sub.add_parser("status", parents=[user_parent])
    sp_boot_sub.add_parser(
        "enable",
        parents=[user_parent],
        help="Enable autologin (root) + lock-on-login autostart (user)",
    )
    sp_boot_sub.add_parser(
        "disable",
        parents=[user_parent],
        help="Disable autologin + remove lock-on-login autostart",
    )

    sp_sddm = sub.add_parser(
        "sddm",
        help="SDDM greeter PIN numpad theme install/uninstall",
    )
    sp_sddm_sub = sp_sddm.add_subparsers(dest="sddm_cmd", required=True)
    sp_sddm_sub.add_parser("status", help="Is pinauth SDDM theme installed/active?")
    ssi = sp_sddm_sub.add_parser("install", help="Install theme system-wide (root)")
    ssi.add_argument(
        "--pin-length",
        type=int,
        default=None,
        help="PIN dots / auto-submit length (default: config PIN_LENGTH)",
    )
    ssi.add_argument(
        "--no-set",
        action="store_true",
        help="Install files but do not set Theme/Current=pinauth",
    )
    ssu = sp_sddm_sub.add_parser("uninstall", help="Remove theme (root)")
    ssu.add_argument(
        "--restore-theme",
        default="breeze",
        help="Theme to set after uninstall (default: breeze)",
    )

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    user = getattr(args, "user", "") or (
        os.environ.get("SUDO_USER") or os.environ.get("USER") or ""
    )
    if args.cmd in {"status", "set", "remove", "test", "unlock", "doctor"} and not user:
        print("No user specified", file=sys.stderr)
        return 1
    if user:
        try:
            user = validate_system_user(user)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1

    if args.cmd == "status":
        return cmd_status(user)
    if args.cmd == "set":
        pin = None
        if getattr(args, "from_file", None):
            try:
                pin = _read_pin_file(args.from_file)
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return 1
        return cmd_set(
            user,
            pin,
            force_weak=args.force_weak,
            skip_password_check=args.skip_password_check,
        )
    if args.cmd == "remove":
        return cmd_remove(user)
    if args.cmd == "test":
        return cmd_test(user)
    if args.cmd == "unlock":
        return cmd_unlock(user)
    if args.cmd == "config":
        if args.config_cmd == "show":
            return cmd_config_show()
        if args.config_cmd == "set":
            return cmd_config_set(args.pair)
    if args.cmd == "enable":
        return cmd_enable(args.target, args.service, pin_only=args.pin_only)
    if args.cmd == "disable":
        return cmd_disable(args.target, args.service)
    if args.cmd == "harden":
        return cmd_harden(
            apply_faillock=not args.no_faillock,
            pin_only=args.pin_only,
            force_config=args.force_config,
            strict=args.strict,
        )
    if args.cmd == "doctor":
        return cmd_doctor(user)

    if args.cmd == "plasma":
        from pinauth import desktop as desk

        if args.plasma_cmd == "status":
            st = desk.plasma_status(user or None)
            print(f"shell:     {st['shell_dir']}")
            print(f"installed: {'yes' if st['installed'] else 'no'}")
            print(f"metadata:  {'yes' if st['has_metadata'] else 'no'} (required — avoids black desktop)")
            print(f"pin panel: {'yes' if st['has_pin_panel'] else 'no'}")
            print(f"numpad:    {'yes' if st['has_numpad'] else 'no'}")
            print(f"settings:  {'yes' if st['has_settings'] else 'no'}")
            if st["installed"] and not st["safe"]:
                print("WARNING: incomplete shell override — run: pinauth plasma install", file=sys.stderr)
                return 1
            return 0
        if args.plasma_cmd == "install":
            cfg = load_config()
            length = args.pin_length if args.pin_length is not None else int(cfg.get("PIN_LENGTH", 6))
            return desk.plasma_install(
                user or None,
                pin_length=length,
                pin_screen=args.pin_screen,
                other_screen_hint=args.hint,
            )
        if args.plasma_cmd == "uninstall":
            return desk.plasma_uninstall(user or None)

    if args.cmd == "boot-keypad":
        from pinauth import desktop as desk

        if args.boot_cmd == "status":
            st = desk.boot_keypad_status(user or None)
            print(f"autostart:     {'yes' if st['autostart'] else 'no'} ({st['autostart_path']})")
            print(f"autologin:     {st['autologin_user'] or '(none)'}")
            print(f"lock_script:   {st['lock_script']}")
            print("note: Plasma Login Manager cannot host a custom greeter keypad;")
            print("      boot-keypad uses autologin + lock screen (opt-in only).")
            return 0
        if args.boot_cmd == "enable":
            target = user or os.environ.get("SUDO_USER") or os.environ.get("USER") or ""
            if not target:
                print("No user specified", file=sys.stderr)
                return 1
            print(f"pinauth boot-keypad enable for {target}")
            print("=" * 48)
            # User bits first (may not need root)
            desk.boot_keypad_enable_user_bits(target if os.geteuid() == 0 else None)
            # Autologin needs root
            if os.geteuid() != 0:
                print("  [INFO] Re-run with sudo to enable greeter autologin:")
                print(f"         sudo pinauth boot-keypad enable -u {target}")
                print("  [OK]   User autostart installed; after sudo, reboot to test.")
                return 0
            desk.boot_keypad_enable_autologin(target)
            # Ensure plasma UI is installed
            pst = desk.plasma_status(target)
            if not pst["installed"]:
                print("  [INFO] Plasma PIN UI not installed — installing with config PIN_LENGTH…")
                cfg = load_config()
                desk.plasma_install(
                    target,
                    pin_length=int(cfg.get("PIN_LENGTH", 6)),
                    pin_screen="middle",
                )
            print("=" * 48)
            print("On next reboot: skip greeter → session starts → PIN keypad lock.")
            print("Disable: sudo pinauth boot-keypad disable -u " + target)
            return 0
        if args.boot_cmd == "disable":
            target = user or os.environ.get("SUDO_USER") or os.environ.get("USER") or ""
            print(f"pinauth boot-keypad disable for {target or 'current user'}")
            desk.boot_keypad_disable_user_bits(target if (target and os.geteuid() == 0) else None)
            if os.geteuid() != 0:
                print("  [INFO] Re-run with sudo to disable greeter autologin:")
                print(f"         sudo pinauth boot-keypad disable -u {target}")
                return 0
            desk.boot_keypad_disable_autologin()
            print("Done.")
            return 0

    if args.cmd == "sddm":
        from pinauth import desktop as desk

        if args.sddm_cmd == "status":
            st = desk.sddm_status()
            print(f"sddm binary:  {'yes' if st['sddm_installed'] else 'no (install sddm to use greeter)'}")
            print(f"theme files:  {'yes' if st['installed'] else 'no'} ({st['path']})")
            print(f"active theme: {st['active_theme'] or '(unknown)'}")
            print(f"pinauth active: {'yes' if st['is_active'] else 'no'}")
            print(f"drop-in:      {st['drop_in']}")
            if st["installed"] and not st["is_active"]:
                print("Hint: sudo pinauth sddm install   # re-apply Current=pinauth")
            if st["is_active"]:
                print("Hint: sudo pinauth enable --target sddm   # accept PIN at greeter")
            return 0
        if args.sddm_cmd == "install":
            cfg = load_config()
            length = (
                args.pin_length
                if args.pin_length is not None
                else int(cfg.get("PIN_LENGTH", 6))
            )
            print(f"pinauth sddm install (pinLength={length})")
            return desk.sddm_install(pin_length=length, set_current=not args.no_set)
        if args.sddm_cmd == "uninstall":
            print("pinauth sddm uninstall")
            return desk.sddm_uninstall(restore_theme=args.restore_theme)

    return 1


if __name__ == "__main__":
    sys.exit(main())
