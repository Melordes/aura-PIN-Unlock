# Installing pinauth

Installing the app **does not** turn on PIN unlock. After install, open **PIN Unlock**
and press **Turn PIN unlock ON**.

## Dependencies (Arch / CachyOS)

```bash
sudo pacman -S --needed pam python python-argon2-cffi python-pyqt6 polkit
```

### Admin password dialog (polkit)

System install places:

`/usr/share/polkit-1/actions/org.pinauth.policy`

When the app needs admin rights it runs:

`pkexec /usr/bin/pinauth …`

You should see a normal message like **“Authentication is required to change PIN unlock settings”** (your account password, not the PIN).

## System install (recommended)

From the project tree:

```bash
cd .
make
sudo make install
```

Then:

```bash
pinauth --version
pinauth-gui          # or open “Aura PIN Unlock” from the app menu
```

### What gets installed

| Path | Purpose |
|------|---------|
| `/usr/bin/pinauth` | Command-line tool |
| `/usr/bin/pinauth-gui` | Desktop app |
| `/usr/lib/security/pam_pinauth.so` | Unlock support |
| `/usr/lib/pinauth/verify-helper` | Minimal privileged launcher for wake unlock |
| `/usr/lib/pinauth/` | Root-owned verifier, Python code, and helpers |
| `/usr/share/pinauth/` | Themes, examples |
| `/usr/share/applications/pinauth-gui.desktop` | App menu entry |
| `/etc/security/pinauth/config` | Settings (created once) |
| `/var/lib/pinauth/` | Lockout data |

### Uninstall package files

```bash
# Optional: turn off PIN unlock first
sudo pinauth disable --target plasma

sudo make uninstall
# Also delete saved PINs and config:
sudo make uninstall PURGE=1
```

## Staged check (no root)

```bash
make install-check
```

## Old prototype under `/usr/local`

The early prototype installed a verifier under `/usr/local`. That verifier
cannot safely access the root-protected PIN store when Plasma runs the locker
as your normal user. This commonly appears as a PIN that works at login but
fails after sleep.

Migrate without risking a lockout:

```bash
# 1. From the current source tree, install the PAM module, verifier, and
#    root-owned mode-4755 helper together.
make
sudo make install

# 2. Keep password fallback enabled while validating the new installation.
sudo /usr/bin/pinauth config set ALLOW_PASSWORD_FALLBACK=1

# 3. Refresh both Plasma PAM targets and inspect the installation.
sudo /usr/bin/pinauth enable --target plasma
sudo /usr/bin/pinauth doctor -u "$USER"

# 4. Lock manually with Meta+L and verify both PIN and account password
#    before testing suspend and resume.

# 5. Only after the new installation works, remove prototype files.
sudo rm -f /usr/local/sbin/pinauth
sudo rm -rf /usr/local/lib/pinauth
# Keep /etc/security/pinauth because your PIN store lives there.
hash -r
```

User wrappers in `~/.local/bin/pinauth` and `pinauth-gui` can stay or be removed;
the system `/usr/bin` copies take priority when `/usr/bin` is first on `PATH`.
Use `type -a pinauth` if the shell appears to run an older copy.

## AUR (later)

See `packaging/arch/PKGBUILD`. After a tagged release:

```bash
# example once published
yay -S pinauth
```
