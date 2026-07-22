"""Shared config / paths / crypto / lockout for pinauth (security-hardened)."""
from __future__ import annotations

import base64
import fcntl
import hashlib
import hmac
import os
import secrets
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

# Packaged FHS paths (override with env for tests)
def _path_override(name: str, default: str) -> Path:
    """Allow path overrides only when an explicit test harness opts in."""
    if os.environ.get("PINAUTH_ALLOW_TEST_OVERRIDES") == "1":
        value = os.environ.get(name)
        if value:
            return Path(value)
    return Path(default)


PREFIX_CONFIG = _path_override("PINAUTH_CONFIG_DIR", "/etc/security/pinauth")
CONFIG_PATH = PREFIX_CONFIG / "config"
USERS_DIR = PREFIX_CONFIG / "users"
BACKUP_DIR = PREFIX_CONFIG / "backups"
FAIL_DIR = _path_override("PINAUTH_FAIL_DIR", "/var/lib/pinauth/faillock")
VERIFY_PATH = _path_override("PINAUTH_VERIFY", "/usr/lib/pinauth/verify")
PAM_PROFILES = _path_override("PINAUTH_PROFILES", "/usr/share/pinauth/pam.d")
FAILLOCK_CONF = _path_override("PINAUTH_FAILLOCK_CONF", "/etc/security/faillock.conf")

# Secure distribution defaults — convenience knobs are opt-in via config.
SECURE_DEFAULTS: dict = {
    "PIN_LENGTH": 6,
    "PIN_DIGITS_ONLY": 1,
    "ALLOW_VARIABLE_LENGTH": 0,
    "PIN_MIN_LENGTH": 6,
    "PIN_MAX_LENGTH": 12,
    "KDF": "argon2id",
    "ARGON2_TIME_COST": 3,
    "ARGON2_MEMORY_KIB": 65536,
    "ARGON2_PARALLELISM": 1,
    "PBKDF2_ITERATIONS": 600000,
    "MAX_FAILURES": 5,
    "LOCKOUT_SECONDS": 900,
    "PROGRESSIVE_LOCKOUT": 1,
    "MAX_LOCKOUT_SECONDS": 3600,
    "ALLOW_PASSWORD_FALLBACK": 1,
    "DENY_ROOT": 1,
    "PROMPT": "PIN:",
    # Reject trivial PINs unless --force-weak
    "REJECT_WEAK_PINS": 1,
    # Ask for account password at enroll time and refuse if equal to PIN
    "REJECT_PIN_EQUALS_PASSWORD": 1,
    # On successful verify, re-hash if record uses weaker/outdated params
    "REHASH_ON_LOGIN": 1,
    # Align pam_faillock with pinauth (used by `pinauth harden`)
    "SYNC_FAILLOCK": 1,
    "FAILLOCK_DENY": 5,
    "FAILLOCK_FAIL_INTERVAL": 900,
    "FAILLOCK_UNLOCK_TIME": 900,
}

# Minimums doctor/harden will warn about (or enforce when applying harden)
HARDENING_FLOOR = {
    "PIN_LENGTH": 6,
    "LOCKOUT_SECONDS": 300,
    "MAX_FAILURES": 5,
    "PBKDF2_ITERATIONS": 600000,
    "ARGON2_MEMORY_KIB": 65536,
    "ARGON2_TIME_COST": 3,
}

_INT_RANGES = {
    "PIN_LENGTH": (4, 12),
    "PIN_DIGITS_ONLY": (0, 1),
    "ALLOW_VARIABLE_LENGTH": (0, 1),
    "PIN_MIN_LENGTH": (4, 12),
    "PIN_MAX_LENGTH": (4, 12),
    "ARGON2_TIME_COST": (1, 10),
    "ARGON2_MEMORY_KIB": (8192, 262144),
    "ARGON2_PARALLELISM": (1, 16),
    "PBKDF2_ITERATIONS": (100000, 10000000),
    "MAX_FAILURES": (1, 100),
    "LOCKOUT_SECONDS": (1, 604800),
    "PROGRESSIVE_LOCKOUT": (0, 1),
    "MAX_LOCKOUT_SECONDS": (1, 604800),
    "ALLOW_PASSWORD_FALLBACK": (0, 1),
    "DENY_ROOT": (0, 1),
    "REJECT_WEAK_PINS": (0, 1),
    "REJECT_PIN_EQUALS_PASSWORD": (0, 1),
    "REHASH_ON_LOGIN": (0, 1),
    "SYNC_FAILLOCK": (0, 1),
    "FAILLOCK_DENY": (1, 100),
    "FAILLOCK_FAIL_INTERVAL": (1, 604800),
    "FAILLOCK_UNLOCK_TIME": (1, 604800),
}


def parse_config_value(key: str, value: str) -> int | str:
    """Validate a config value before it reaches authentication code."""
    if key in _INT_RANGES:
        try:
            parsed = int(value, 10)
        except ValueError as exc:
            raise ValueError(f"{key} must be an integer") from exc
        lo, hi = _INT_RANGES[key]
        if not lo <= parsed <= hi:
            raise ValueError(f"{key} must be between {lo} and {hi}")
        return parsed
    if key == "KDF":
        aliases = {"argon2": "argon2id", "pbkdf2": "pbkdf2_sha256"}
        parsed = aliases.get(value.lower(), value.lower())
        if parsed not in {"argon2id", "pbkdf2_sha256"}:
            raise ValueError("KDF must be argon2id or pbkdf2_sha256")
        return parsed
    if key == "PROMPT":
        if not value or len(value) > 64 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("PROMPT must be 1–64 printable characters")
        return value
    raise ValueError(f"Unknown config key: {key}")


def load_config(path: Path | None = None) -> dict:
    cfg = dict(SECURE_DEFAULTS)
    p = path or CONFIG_PATH
    if not p.exists():
        return cfg
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if k not in SECURE_DEFAULTS:
            continue
        try:
            cfg[k] = parse_config_value(k, v)
        except ValueError:
            # Invalid policy must fail to the compiled secure default, not flow
            # into KDF allocation, lockout, or PAM configuration.
            cfg[k] = SECURE_DEFAULTS[k]
    if int(cfg["PIN_MIN_LENGTH"]) > int(cfg["PIN_MAX_LENGTH"]):
        cfg["PIN_MIN_LENGTH"] = SECURE_DEFAULTS["PIN_MIN_LENGTH"]
        cfg["PIN_MAX_LENGTH"] = SECURE_DEFAULTS["PIN_MAX_LENGTH"]
    return cfg


def write_config_value(key: str, value: str, path: Path | None = None) -> None:
    p = path or CONFIG_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    if p.exists():
        lines = p.read_text(encoding="utf-8").splitlines()
    found = False
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#") or "=" not in stripped:
            out.append(line)
            continue
        k, _ = stripped.split("=", 1)
        if k.strip() == key:
            out.append(f"{key}={value}")
            found = True
        else:
            out.append(line)
    if not found:
        if out and out[-1].strip():
            out.append("")
        out.append(f"{key}={value}")
    _atomic_write(p, "\n".join(out) + "\n", 0o644)


def write_secure_config(path: Path | None = None, *, force: bool = False) -> Path:
    """Write full secure default config (does not wipe comments unless force)."""
    p = path or CONFIG_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists() and not force:
        # Merge: ensure every SECURE_DEFAULTS key exists without clobbering
        # personal values. New faillock keys follow this machine's lockout.
        present: set[str] = set()
        file_vals: dict[str, str] = {}
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                k, v = stripped.split("=", 1)
                k, v = k.strip(), v.strip()
                present.add(k)
                file_vals[k] = v
        lockout = file_vals.get("LOCKOUT_SECONDS", str(SECURE_DEFAULTS["LOCKOUT_SECONDS"]))
        max_fail = file_vals.get("MAX_FAILURES", str(SECURE_DEFAULTS["MAX_FAILURES"]))
        derived = {
            "FAILLOCK_DENY": max_fail,
            "FAILLOCK_FAIL_INTERVAL": lockout,
            "FAILLOCK_UNLOCK_TIME": lockout,
        }
        for k, v in SECURE_DEFAULTS.items():
            if k not in present:
                write_config_value(k, str(derived.get(k, v)), p)
        return p
    lines = [
        "# /etc/security/pinauth/config — pinauth secure defaults",
        "# Generated by pinauth harden. Edit carefully; run: pinauth doctor",
        "",
    ]
    for k, v in SECURE_DEFAULTS.items():
        lines.append(f"{k}={v}")
    lines.append("")
    _atomic_write(p, "\n".join(lines), 0o644)
    return p


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


def argon2_available() -> bool:
    try:
        from argon2.low_level import Type, hash_secret_raw  # noqa: F401

        return True
    except ImportError:
        return False


def effective_kdf(cfg: dict) -> str:
    kdf = str(cfg.get("KDF", "argon2id")).lower()
    if kdf in ("argon2",):
        return "argon2id"
    if kdf in ("pbkdf2",):
        return "pbkdf2_sha256"
    return kdf


def hash_pin(pin: str, cfg: dict) -> str:
    kdf = effective_kdf(cfg)
    if kdf == "argon2id":
        if not argon2_available():
            raise RuntimeError(
                "argon2-cffi is required for KDF=argon2id; "
                "install it or explicitly configure pbkdf2_sha256"
            )
        return _hash_argon2id(pin, cfg)
    if kdf == "pbkdf2_sha256":
        return _hash_pbkdf2(pin, cfg)
    raise ValueError(f"Unknown KDF: {kdf}")


def _hash_pbkdf2(pin: str, cfg: dict) -> str:
    iterations = int(cfg.get("PBKDF2_ITERATIONS", 600000))
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def _hash_argon2id(pin: str, cfg: dict) -> str:
    from argon2.low_level import Type, hash_secret_raw

    time_cost = int(cfg.get("ARGON2_TIME_COST", 3))
    memory_kib = int(cfg.get("ARGON2_MEMORY_KIB", 65536))
    parallelism = int(cfg.get("ARGON2_PARALLELISM", 1))
    salt = secrets.token_bytes(16)
    raw = hash_secret_raw(
        secret=pin.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
    )
    return (
        f"argon2id$v=19$m={memory_kib},t={time_cost},p={parallelism}"
        f"${_b64(salt)}${_b64(raw)}"
    )


def verify_pin_record(pin: str, record: str) -> bool:
    record = record.strip()
    if record.startswith("argon2id$"):
        return _verify_argon2id(pin, record)
    if record.startswith("pbkdf2_sha256$"):
        return _verify_pbkdf2(pin, record)
    return False


def _verify_pbkdf2(pin: str, record: str) -> bool:
    try:
        algo, iters_s, salt_hex, hash_hex = record.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except Exception:
        return False
    if not 1 <= iters <= 10000000 or not 8 <= len(salt) <= 64 or len(expected) != 32:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, iters)
    return hmac.compare_digest(digest, expected)


def _verify_argon2id(pin: str, record: str) -> bool:
    try:
        from argon2.low_level import Type, hash_secret_raw
    except ImportError:
        return False
    try:
        parts = record.split("$")
        if len(parts) != 5 or parts[0] != "argon2id":
            return False
        params = parts[2]
        salt = _b64d(parts[3])
        expected = _b64d(parts[4])
        kv = dict(x.split("=", 1) for x in params.split(","))
        memory_kib = int(kv["m"])
        time_cost = int(kv["t"])
        parallelism = int(kv["p"])
    except Exception:
        return False
    if (
        not 1 <= memory_kib <= 262144
        or not 1 <= time_cost <= 10
        or not 1 <= parallelism <= 16
        or not 8 <= len(salt) <= 64
        or len(expected) != 32
    ):
        return False
    raw = hash_secret_raw(
        secret=pin.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=len(expected),
        type=Type.ID,
    )
    return hmac.compare_digest(raw, expected)


def record_needs_rehash(record: str, cfg: dict) -> bool:
    """True if stored hash is weaker/outdated vs current policy."""
    record = record.strip()
    want = effective_kdf(cfg)
    if record.startswith("pbkdf2_sha256$"):
        if want == "argon2id":
            return True
        try:
            iters = int(record.split("$")[1])
        except Exception:
            return True
        return iters < int(cfg.get("PBKDF2_ITERATIONS", 600000))
    if record.startswith("argon2id$"):
        if want != "argon2id":
            return False
        try:
            parts = record.split("$")
            kv = dict(x.split("=", 1) for x in parts[2].split(","))
            m = int(kv["m"])
            t = int(kv["t"])
            p = int(kv["p"])
        except Exception:
            return True
        return (
            m < int(cfg.get("ARGON2_MEMORY_KIB", 65536))
            or t < int(cfg.get("ARGON2_TIME_COST", 3))
            or p < int(cfg.get("ARGON2_PARALLELISM", 1))
        )
    return True


def rehash_pin_file(user: str, pin: str, cfg: dict) -> None:
    ensure_store_dirs()
    write_pin_record(user, hash_pin(pin, cfg))


def validate_pin(pin: str, cfg: dict) -> str | None:
    if cfg.get("PIN_DIGITS_ONLY", 1) and not pin.isdigit():
        return "PIN must be digits only"
    if int(cfg.get("ALLOW_VARIABLE_LENGTH", 0)):
        lo = int(cfg.get("PIN_MIN_LENGTH", 6))
        hi = int(cfg.get("PIN_MAX_LENGTH", 12))
        if not (lo <= len(pin) <= hi):
            return f"PIN must be {lo}–{hi} characters"
    else:
        n = int(cfg.get("PIN_LENGTH", 6))
        if len(pin) != n:
            return f"PIN must be exactly {n} digits"
    return None


def is_weak_pin(pin: str) -> str | None:
    if not pin:
        return "PIN is empty"
    if not pin.isdigit():
        return None  # non-digit handled elsewhere
    if len(set(pin)) == 1:
        return "PIN is all the same digit"
    # ascending / descending digit walks (incl. wrap like 89012)
    if len(pin) >= 3:
        digits = [int(c) for c in pin]
        asc = all(digits[i] == (digits[0] + i) % 10 for i in range(len(digits)))
        desc = all(digits[i] == (digits[0] - i) % 10 for i in range(len(digits)))
        if asc or desc:
            return "PIN looks like a simple sequence"
    # repeating 2-digit motif: 121212, 1121121…
    if len(pin) >= 4:
        motif = pin[:2]
        if motif * (len(pin) // 2) == pin[: len(pin) - (len(pin) % 2)]:
            if len(pin) % 2 == 0 or pin[-1] == motif[0]:
                if motif[0] != motif[1] or len(set(pin)) == 1:
                    if pin == (motif * ((len(pin) + 1) // 2))[: len(pin)]:
                        return "PIN looks like a repeating pattern"
    commons = {
        "0000", "1111", "2222", "1234", "4321", "1212", "2121",
        "12345", "54321", "00000", "11111",
        "123456", "654321", "000000", "111111", "112233", "121212",
        "123123", "123321", "147258", "159357", "2580", "0852",
        "012345", "987654",
    }
    if pin in commons:
        return "PIN is a commonly used value"
    if len(pin) == 4 and 1980 <= int(pin) <= 2035:
        return "PIN looks like a year"
    return None


def pin_equals_password(pin: str, password: str) -> bool:
    if not password:
        return False
    # constant-time compare of equal-length only; if lengths differ, not equal
    a = pin.encode("utf-8")
    b = password.encode("utf-8")
    if len(a) != len(b):
        # still do dummy compare to reduce trivial timing signal
        hmac.compare_digest(a, a)
        return False
    return hmac.compare_digest(a, b)


# ---- lockout ---------------------------------------------------------------

def safe_user_component(user: str) -> str:
    """Reject traversal and malformed account names before path construction."""
    if (
        not user
        or user in {".", ".."}
        or "/" in user
        or "\x00" in user
        or len(os.fsencode(user)) > 255
    ):
        raise ValueError("invalid user name")
    return user


def _atomic_write(path: Path, body: str, mode: int) -> None:
    """Replace a file atomically without following a destination symlink."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        tmp.unlink(missing_ok=True)
        raise


def atomic_write_text(path: Path, body: str, mode: int = 0o600) -> None:
    _atomic_write(path, body, mode)


def fail_path(user: str) -> Path:
    return FAIL_DIR / f"{safe_user_component(user)}.fail"


@contextmanager
def _named_user_lock(user: str, purpose: str):
    _ensure_private_directory(FAIL_DIR)
    lock_path = FAIL_DIR / f".{safe_user_component(user)}.{purpose}.lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or (os.geteuid() == 0 and info.st_uid != 0)
        ):
            raise PermissionError(f"unsafe lock file: {lock_path}")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _failure_lock(user: str):
    return _named_user_lock(user, "state")


def authentication_lock(user: str):
    """Serialize a user's complete check/KDF/update authentication transaction."""
    return _named_user_lock(user, "auth")


def write_pin_record(user: str, record: str) -> None:
    ensure_store_dirs()
    _atomic_write(USERS_DIR / safe_user_component(user), record.strip() + "\n", 0o600)


def _read_fail(user: str) -> tuple[int, float, int]:
    """Return (fail_count, last_ts, lockout_events)."""
    p = fail_path(user)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return 0, 0.0, 0
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or (os.geteuid() == 0 and info.st_uid != 0)
        ):
            raise PermissionError(f"unsafe failure file: {p}")
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            fd = -1
            parts = stream.read(256).strip().split(":")
        count = int(parts[0])
        ts = float(parts[1]) if len(parts) > 1 else 0.0
        events = int(parts[2]) if len(parts) > 2 else 0
        return count, ts, events
    except (ValueError, UnicodeError):
        return 0, 0.0, 0
    finally:
        if fd >= 0:
            os.close(fd)


def _write_fail(user: str, count: int, ts: float, events: int) -> None:
    _ensure_private_directory(FAIL_DIR)
    p = fail_path(user)
    _atomic_write(p, f"{count}:{ts}:{events}\n", 0o600)
    try:
        p.chmod(0o600)
        FAIL_DIR.chmod(0o700)
    except OSError:
        pass


def lockout_duration(cfg: dict, lockout_events: int) -> int:
    base = int(cfg.get("LOCKOUT_SECONDS", 900))
    cap = int(cfg.get("MAX_LOCKOUT_SECONDS", 3600))
    if not int(cfg.get("PROGRESSIVE_LOCKOUT", 1)):
        return min(base, cap)
    mult = min(2 ** max(lockout_events, 0), 4)
    return min(base * mult, cap)


def is_locked(user: str, cfg: dict) -> tuple[bool, int]:
    """Return (locked, seconds_remaining)."""
    with _failure_lock(user):
        count, ts, events = _read_fail(user)
        max_f = int(cfg.get("MAX_FAILURES", 5))
        if count < max_f:
            return False, 0
        dur = lockout_duration(cfg, max(events - 1, 0))
        remaining = int(dur - (time.time() - ts))
        if remaining > 0:
            return True, remaining
        # Start a fresh attempt window while preserving the lockout streak.
        # A successful authentication clears the streak entirely.
        _write_fail(user, 0, 0.0, events)
        return False, 0


def record_failure(user: str, cfg: dict) -> None:
    with _failure_lock(user):
        count, _ts, events = _read_fail(user)
        count += 1
        max_f = int(cfg.get("MAX_FAILURES", 5))
        now = time.time()
        if count >= max_f:
            events += 1
        _write_fail(user, count, now, events)


def _clear_failures_unlocked(user: str) -> None:
    p = fail_path(user)
    try:
        p.unlink()
    except OSError:
        pass


def clear_failures(user: str) -> None:
    with _failure_lock(user):
        _clear_failures_unlocked(user)


def _ensure_directory(path: Path, mode: int) -> None:
    """Ensure root-owned directory at path with exact mode (no symlinks)."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        path.mkdir(parents=True, mode=mode)
        info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or (os.geteuid() == 0 and info.st_uid != 0)
    ):
        raise PermissionError(f"unsafe directory: {path}")
    path.chmod(mode)


def _ensure_private_directory(path: Path) -> None:
    _ensure_directory(path, 0o700)


def ensure_store_dirs() -> None:
    PREFIX_CONFIG.mkdir(parents=True, exist_ok=True)
    prefix_info = PREFIX_CONFIG.lstat()
    if not stat.S_ISDIR(prefix_info.st_mode) or stat.S_ISLNK(prefix_info.st_mode):
        raise PermissionError(f"unsafe config directory: {PREFIX_CONFIG}")
    if os.geteuid() == 0 and prefix_info.st_uid != 0:
        raise PermissionError(f"config directory is not root-owned: {PREFIX_CONFIG}")
    PREFIX_CONFIG.chmod(0o755)
    # users/: 0711 so a desktop user can *stat their own* enrollment file
    # (GUI/status need Enrolled: yes/no). Hash files stay root:root 0600 —
    # content is never world-readable; only existence for a known name is visible.
    _ensure_directory(USERS_DIR, 0o711)
    _ensure_private_directory(FAIL_DIR)


def user_is_enrolled(user: str) -> bool | None:
    """
    Whether a PIN hash exists for user.

    Returns:
      True / False when the store is searchable, or None when permissions
      prevent checking (legacy 0700 users/ directory as non-root).
    """
    try:
        name = safe_user_component(user)
    except ValueError:
        return False
    path = USERS_DIR / name
    try:
        if not USERS_DIR.is_dir():
            return False
        if not os.access(USERS_DIR, os.X_OK):
            return None
        return path.is_file()
    except OSError:
        return None


def check_store_permissions() -> list[str]:
    """Return list of permission problems."""
    issues: list[str] = []
    if USERS_DIR.is_dir():
        mode = USERS_DIR.stat().st_mode & 0o777
        # 0711 = owner rwx, others can search known names only (no readdir).
        if mode != 0o711 and mode != 0o700:
            issues.append(
                f"{USERS_DIR} mode {oct(mode)} (want 0711 searchable, hash files 0600)"
            )
        elif mode == 0o700:
            issues.append(
                f"{USERS_DIR} mode 0700 — desktop status cannot see enrollment; "
                f"run: sudo pinauth harden  (upgrades to 0711)"
            )
    if FAIL_DIR.is_dir():
        mode = FAIL_DIR.stat().st_mode & 0o777
        if mode & 0o077:
            issues.append(f"{FAIL_DIR} mode {oct(mode)} is group/world accessible (want 0700)")
        for p in FAIL_DIR.iterdir():
            try:
                info = p.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                issues.append(f"{p} is not a regular file")
                continue
            file_mode = stat.S_IMODE(info.st_mode)
            if file_mode != 0o600:
                issues.append(f"{p} mode {oct(file_mode)} (want 0600)")
            if info.st_uid != 0 and os.geteuid() == 0:
                issues.append(f"{p} not owned by root")
    # Listing users/ may fail for non-root (no read bit on 0711); only root checks files.
    if os.geteuid() == 0 and USERS_DIR.is_dir():
        for p in USERS_DIR.glob("*"):
            if not p.is_file():
                continue
            mode = p.stat().st_mode & 0o777
            if mode != 0o600:
                issues.append(f"{p} mode {oct(mode)} (want 0600)")
            if p.stat().st_uid != 0:
                issues.append(f"{p} not owned by root")
    return issues


def faillock_conf_body(cfg: dict) -> str:
    deny = int(cfg.get("FAILLOCK_DENY", cfg.get("MAX_FAILURES", 5)))
    interval = int(cfg.get("FAILLOCK_FAIL_INTERVAL", cfg.get("LOCKOUT_SECONDS", 900)))
    unlock = int(cfg.get("FAILLOCK_UNLOCK_TIME", cfg.get("LOCKOUT_SECONDS", 900)))
    return (
        "# Managed by pinauth harden — online lockout aligned with pinauth\n"
        f"deny = {deny}\n"
        f"fail_interval = {interval}\n"
        f"unlock_time = {unlock}\n"
        "silent\n"
    )


def write_faillock_conf(cfg: dict, path: Path | None = None) -> Path:
    p = path or FAILLOCK_CONF
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists():
        bak = p.with_suffix(p.suffix + ".bak.pinauth")
        if not bak.exists():
            bak.write_text(p.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    _atomic_write(p, faillock_conf_body(cfg), 0o644)
    return p
