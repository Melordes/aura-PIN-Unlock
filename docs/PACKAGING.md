# Packaging pinauth

## FHS layout (installed)

```
/usr/bin/pinauth
/usr/lib/security/pam_pinauth.so
/usr/lib/pinauth/verify
/usr/share/pinauth/pam.d/          # profile templates
/usr/share/pinauth/config.example
/usr/share/doc/pinauth/
/etc/security/pinauth/config       # created on first install if missing
/etc/security/pinauth/users/       # root:root 0711 (searchable); files 0600
/var/lib/pinauth/faillock/         # root:root 0700
```

**Do not install to `/usr/local` in packages.** That path is for manual/dev installs.

## Split packages (recommended)

### `pinauth` (core)

Depends: `pam`, `python`, `python-argon2-cffi` (or bundled), `libxcrypt` as needed  
Optdepends: `cryptsetup` (for `pinauth doctor` LUKS checks)

### `pinauth-plasma` (optional)

Depends: `pinauth`, `plasma-workspace`  
Installs lock-screen UI via `pinauth-plasma-install` (user or system mode).

## Arch / AUR

See `packaging/arch/PKGBUILD`.

Suggested AUR names:

- `pinauth`
- `pinauth-plasma`

## Enable is separate from install

`pacman -S pinauth` must **not** rewrite `/etc/pam.d/*`.

User runs:

```bash
sudo pinauth enable --target plasma
```

This keeps upgrades from surprising people with a locked-out greeter.

## Upgrade policy

- Config: ship `config.example`; never overwrite `/etc/security/pinauth/config` if present
- User hashes: migrate KDF on next `pinauth set` only (do not rehash blindly)
- PAM profiles: update templates; re-run `pinauth enable` only if stack needs refresh

## Testing matrix

| DE / DM | Login service | Lock service |
|---------|---------------|--------------|
| Plasma + plasma-login-manager | `plasmalogin` | `kde` |
| Plasma + SDDM | `sddm` | `kde` |
| GNOME + GDM | `gdm` / `gdm-password` | `gnome-screensaver` / gdm |
| Other | document template | document template |

## Reproducible local install

```bash
make clean all
sudo make install
sudo pinauth doctor
```
