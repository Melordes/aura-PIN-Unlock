# Aura PIN Unlock

**Local PIN authentication for Linux desktops**, separate from your account password.

Use a short PIN to unlock the session / greeter, while keeping a strong password for `sudo`, SSH, and recovery.

> **Not Flatpak/Snap.** PIN auth is PAM + system policy. This is a normal distro package (AUR first).

## Security model (honest)

| Claim | Reality |
|-------|---------|
| Like Windows Hello PIN? | **Partly.** Same *idea* (local unlock secret ≠ admin password). **Not** TPM-bound by default. |
| Stronger than a password? | **No** (raw entropy). A 6-digit PIN is ~20 bits. A good password is far more. |
| Safe for daily unlock? | **Yes, if** lockout is on, disk encryption is recommended, and PIN ≠ password. |
| Protects a stolen disk? | **Only if** the machine uses **LUKS/FDE**. pinauth cannot replace disk encryption. |

### What pinauth *does*

- Stores a **salted, iterated hash** of the PIN (default: Argon2id; PBKDF2-SHA256 supported)
- Rate-limits failures (**lockout**)
- Hooks **login / screen lock / wake-from-sleep** PAM stacks only by default
- Keeps PIN hashes and lockout files root-only while supporting Plasma wake unlock
- **Never** installs into `sudo` / `su` / polkit by default

### What pinauth *does not* do (by design)

- Does **not** change `/etc/shadow` or your account password
- Does **not** enable autologin
- Does **not** claim to replace full-disk encryption
- Does **not** auto-patch greeters that forbid custom QML (e.g. Plasma Login Manager)

## Packages

| Package | Purpose |
|---------|---------|
| `pinauth` | Core: CLI, privileged verifier helper, PAM module, config, PAM *profiles* |
| `pinauth-plasma` *(optional)* | Plasma lock-screen PIN UI (numpad + dots) |
| `pinauth-sddm` *(optional)* | SDDM theme snippets / hooks *(planned)* |

## Quick start (after install)

```bash
# 0) Crypto dependency (Arch/CachyOS)
sudo pacman -S python-argon2-cffi

# 1) Apply secure defaults + faillock + permissions
sudo pinauth harden

# 2) Enroll a PIN (rejects weak PINs; optional PIN≠password check)
sudo pinauth set -u "$USER"

# 3) Enable PAM for your display manager / lock screen (opt-in)
sudo pinauth enable --target plasma   # plasmalogin + kde lock
# or:  sudo pinauth enable --target sddm
# or:  sudo pinauth enable --target gdm

# 4) Check health + security advice
sudo pinauth doctor -u "$USER"
```

After setup, lock once with Meta+L and confirm that both your PIN and account
password work before testing suspend and resume.

Disable cleanly:

```bash
sudo pinauth disable --target plasma
sudo pinauth remove -u "$USER"
```

### Desktop app (Aura PIN Unlock)

```bash
# From the project (already installed for your user):
pinauth-gui
# or click **Aura PIN Unlock** on the Desktop / in the app menu
```

GUI tabs cover status, PIN setup, look & feel, and more options.

### Desktop UX (Plasma)

```bash
# PIN keypad on lock screen (Meta+L), using a safe full-shell install
pinauth plasma install -u "$USER" --pin-length 5 --pin-screen middle
pinauth plasma status

# Optional: keypad right after reboot (autologin + lock). NOT a secure default.
sudo pinauth boot-keypad enable -u "$USER"

# SDDM greeter with PIN numpad (if you use SDDM instead of plasma-login-manager)
sudo pinauth sddm install
sudo pinauth enable --target sddm
```

See [`docs/DESKTOP.md`](docs/DESKTOP.md).

## Upgrading an existing installation

Older development versions may accept the PIN at login but fail after sleep
because Plasma runs its screen locker as the logged-in user. Current versions
install a small root-owned `verify-helper` so the locker can verify the PIN
without exposing root-only hashes or lockout files.

```bash
git pull
make
sudo make install
sudo /usr/bin/pinauth config set ALLOW_PASSWORD_FALLBACK=1
sudo /usr/bin/pinauth enable --target plasma
sudo /usr/bin/pinauth doctor -u "$USER"
```

Test with Meta+L before suspending. Remove legacy `/usr/local` files only after
the new installation works. See the
[`/usr/local` migration steps](docs/INSTALL.md#old-prototype-under-usrlocal)
for the safe cleanup sequence.

## Configuration

Primary file: **`/etc/security/pinauth/config`**

All options can be changed without recompiling. See [`config/config.example`](config/config.example) and [`docs/SECURITY.md`](docs/SECURITY.md).

| Option | Secure default | Meaning |
|--------|----------------|---------|
| `PIN_LENGTH` | `6` | Exact PIN length (4–12) |
| `PIN_DIGITS_ONLY` | `1` | Digits only |
| `PIN_MIN_LENGTH` | `6` | Floor when allowing variable length |
| `ALLOW_VARIABLE_LENGTH` | `0` | If `1`, accept min..max length |
| `KDF` | `argon2id` | `argon2id` or `pbkdf2_sha256` |
| `ARGON2_TIME_COST` | `3` | Argon2 passes |
| `ARGON2_MEMORY_KIB` | `65536` | 64 MiB |
| `ARGON2_PARALLELISM` | `1` | Threads |
| `PBKDF2_ITERATIONS` | `600000` | Only if KDF=pbkdf2 |
| `MAX_FAILURES` | `5` | Attempts before lockout |
| `LOCKOUT_SECONDS` | `900` | 15 minutes |
| `PROGRESSIVE_LOCKOUT` | `1` | Longer lockouts after repeats |
| `ALLOW_PASSWORD_FALLBACK` | `1` | Also accept account password |
| `DENY_ROOT` | `1` | Never accept PIN for root |
| `PROMPT` | `PIN: ` | PAM prompt text |

**Home convenience knobs** are off by default. Set them only on machines that need them:

| Option / feature | Package default | Personal override example |
|------------------|-----------------|---------------------------|
| Lockout duration | **900 s (15 min)** | `LOCKOUT_SECONDS=180` (3 min) |
| PIN length | **6** | `PIN_LENGTH=5` |
| Autologin + lock-for-keypad | **off** | optional helper scripts |
| Plasma numpad UI | **off** (optional pkg) | `pinauth-plasma-install` |

Package defaults apply to **new installs**. Your own `/etc/security/pinauth/config` is never forced up to 15 minutes by `pinauth harden` unless you pass `--strict`.

```bash
# Optional home overrides (example)
sudo pinauth config set LOCKOUT_SECONDS=180
sudo pinauth config set FAILLOCK_UNLOCK_TIME=180
sudo pinauth harden --no-faillock   # or re-run harden; it syncs faillock to your LOCKOUT_SECONDS
sudo pinauth doctor -u "$USER"
```

## Architecture

```
┌──────────────────┐     ┌─────────────────────┐
│ Greeter / Locker │────▶│ PAM service stack   │
│ (sddm, plasma,…) │     │ auth sufficient     │
└──────────────────┘     │   pam_pinauth.so    │
                         └──────────┬──────────┘
                                    │ PIN via pipe
                         ┌──────────▼──────────┐
                         │ verify-helper       │
                         │  • clean environment│
                         │  • fixed verifier   │
                         └──────────┬──────────┘
                                    │ root-only access
                         ┌──────────▼──────────┐
                         │ pinauth-verify      │
                         │  • lockout          │
                         │  • KDF verify       │
                         └──────────┬──────────┘
                                    │
                         /etc/security/pinauth/users/<user>
                         /var/lib/pinauth/faillock/
```

## Status

| Component | Status |
|-----------|--------|
| Core hash + CLI + verify | Implemented (this tree) |
| PAM module | Implemented |
| Plasma wake unlock helper | Implemented |
| `harden` / `enable` / `disable` / `doctor` | Implemented |
| Weak PIN + PIN≠password + rehash-on-login | Implemented |
| Progressive lockout + faillock sync | Implemented |
| Unit tests (`make test`) | Implemented |
| Plasma lock UI (`pinauth plasma install`) | Implemented |
| Boot keypad helper (`pinauth boot-keypad`) | Implemented (opt-in) |
| SDDM greeter numpad (`pinauth sddm install`) | Implemented |
| AUR `PKGBUILD` | Scaffold |
| TPM/FIDO binding | Future |

## Install

```bash
cd .
make
sudo make install
# or: ./scripts/install-system.sh
```

See [`docs/INSTALL.md`](docs/INSTALL.md).  
**Install does not enable PIN unlock.** Open **Aura PIN Unlock** and press **Turn PIN unlock ON**.

```bash
make install-check   # staged layout test, no root
sudo make uninstall  # remove package files
```

## Development

```bash
cd Projects/pinauth
make test
make
```

See [`docs/PACKAGING.md`](docs/PACKAGING.md).

## License

GPL-2.0-or-later (PAM / system integration). UI QML files follow upstream KDE licenses where derived.
