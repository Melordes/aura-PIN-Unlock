# Desktop UX (Plasma)

## PIN lock screen (numpad)

Plasma Login Manager **cannot** load custom greeter QML. The PIN keypad lives on the
**lock screen** (`Meta+L` / kscreenlocker).

### Install (per user, safe)

```bash
# Uses full shell copy + overlay (never a partial shell — that blacks out the desktop)
pinauth plasma install -u "$USER"

# Match a 5-digit personal PIN and pin the pad to a connector:
pinauth plasma install -u "$USER" --pin-length 5 --pin-screen name:DP-2

# All monitors / geometric middle (default) / primary
pinauth plasma install --pin-screen all
pinauth plasma install --pin-screen middle
pinauth plasma install --pin-screen primary
```

```bash
pinauth plasma status
pinauth plasma uninstall -u "$USER"
```

### What install does

1. Copies **entire** `/usr/share/plasma/shells/org.kde.plasma.desktop` →
   `~/.local/share/plasma/shells/org.kde.plasma.desktop` (includes `metadata.json`)
2. Overlays pinauth QML: `LockScreenUi`, `PinLockPanel`, `PinNumpad`, `PinAuthUiSettings`
3. Writes install-time settings into `PinAuthUiSettings.qml`

### Layout

- Avatar → name → status → PIN dots → numpad → session actions  
- No overlapping stock password field  
- UI visible immediately on lock (no “wake screensaver” step)

---

## Boot keypad (opt-in only)

Because the greeter has no custom QML, the supported way to get a keypad **after reboot** is:

1. **Autologin** (plasmalogin)  
2. **Lock immediately** on session start → PIN pad  

This is **not** a secure default. Enable only if you want that UX.

```bash
# Installs autostart lock helper; with sudo also enables autologin
sudo pinauth boot-keypad enable -u "$USER"

pinauth boot-keypad status
sudo pinauth boot-keypad disable -u "$USER"
```

Skip one autolock: `PINAUTH_NO_AUTOLOCK=1`

---

## SDDM greeter (PIN numpad)

Full greeter theme with avatar list, PIN dots, and on-screen numpad.

### Install

```bash
# Requires root. Installs to /usr/share/sddm/themes/pinauth and sets Current=pinauth
sudo pinauth sddm install
# Personal 5-digit PIN:
sudo pinauth sddm install --pin-length 5

# Accept PIN at the greeter (PAM)
sudo pinauth enable --target sddm

# If you currently use plasma-login-manager and want SDDM instead:
#   sudo systemctl disable --now plasmalogin
#   sudo systemctl enable --now sddm
```

```bash
pinauth sddm status
sudo pinauth sddm uninstall          # restore Theme Current=breeze
sudo pinauth sddm uninstall --restore-theme breeze
```

### Notes

- Theme id: **pinauth** (based on KDE Breeze SDDM theme)
- PIN is submitted as the greeter “password” field → works with `pam_pinauth`
- Account password fallback still works if `ALLOW_PASSWORD_FALLBACK=1`
- Does not change Plasma lock UI (`pinauth plasma install` is separate)
- `theme.conf` key `pinLength` controls dots / auto-submit
