# Installing pinauth

Installing the app **does not** turn on PIN unlock. After install, open **PIN Unlock**
and press **Turn PIN unlock ON**.

## Dependencies (Arch / CachyOS)

```bash
sudo pacman -S --needed pam python python-pyqt6 polkit
# Recommended for stronger PIN storage:
sudo pacman -S --needed python-argon2-cffi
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
| `/usr/lib/pinauth/` | Python code + helpers |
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

If you previously installed a development copy under `/usr/local`:

```bash
sudo rm -f /usr/local/sbin/pinauth
sudo rm -rf /usr/local/lib/pinauth
# Keep /etc/security/pinauth — your PIN store lives there
```

User wrappers in `~/.local/bin/pinauth` and `pinauth-gui` can stay or be removed;
the system `/usr/bin` copies take priority when `/usr/bin` is first on `PATH`.

## AUR (later)

See `packaging/arch/PKGBUILD`. After a tagged release:

```bash
# example once published
yay -S pinauth
```
