# Changelog

## 0.2.1 — 2026-07-22

### Fixes
- **Wake / suspend unlock**: privileged `verify-helper` (setuid root) so Plasma lock after sleep can verify PINs while hashes stay root-only.
- **Display-idle / Meta+L pad**: ship and register Plasma `PasswordSync` singleton in lockscreen `qmldir` (fixes PAM “conversation failed” / undefined QString).
- **Desktop status / GUI “not enrolled”**: users store directory is **0711** so a normal user can detect their own enrollment without reading the hash (still **0600** root-only).

### Packaging
- Hard dependency on `python-argon2-cffi` in Arch PKGBUILD.
- Version bump to 0.2.1.

## 0.2.0 — 2026-07-22

- Initial public Aura PIN Unlock tree: CLI, GUI, PAM, Plasma lock UI, SDDM theme assets, polkit, first-run wizard, secure package defaults.
