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
make
sudo make install
# optional: sudo pacman -S python-argon2-cffi
pinauth-gui
# Then: Turn PIN unlock ON
```

See `docs/INSTALL.md`.
