# Aura PIN Unlock — clean distribution copy

This folder is a **portable source package** of Aura PIN Unlock (internal name: pinauth).

## What is included
- CLI (`pinauth`)
- Desktop app (`pinauth-gui` / **Aura PIN Unlock**)
- PAM module, Plasma lock UI, SDDM theme assets
- Secure **package defaults** (6-digit PIN, 15-minute lockout, argon2id preferred)
- Docs and Arch PKGBUILD scaffold

## What is NOT included
- Anyone’s personal PIN hash or `/etc/security/pinauth` data
- Machine-specific settings (3-minute lockout, 5-digit PIN, autologin helpers)
- Build artifacts or local user wrappers

## Quick start (on a new machine)
```bash
cd "aura-pin-unlock"
# Arch/CachyOS deps (example):
#   sudo pacman -S --needed pam python python-argon2-cffi python-pyqt6 polkit gcc make
make
sudo make install
pinauth-gui
# Then: Turn PIN unlock ON  (install alone never enables PIN unlock)
# Optional numpad: pinauth plasma install
```

Requires **0.2.1+** for correct wake unlock + lock-screen pad. See `CHANGELOG.md` and `docs/INSTALL.md`.
