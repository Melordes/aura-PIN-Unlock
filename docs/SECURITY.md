# pinauth security model

## Threat model

### In scope (we try to help)

1. **Casual physical access** — roommate / family tries random PINs at the lock screen.
2. **Session unlock convenience** — short secret for unlock without exposing admin password to shoulder-surfing as often.
3. **Separation of powers** — desktop unlock ≠ `sudo` / root.

### Out of scope (we cannot fix alone)

1. **Stolen powered-off disk without FDE** — attacker images the drive, offline-attacks the PIN hash (small keyspace).
2. **Evil maid with full root while unlocked** — already owns the session.
3. **Network phishing of “your PIN”** — PIN is local-only; don’t reuse it as a website password.
4. **TPM-class device binding** — not implemented yet (Windows Hello’s main advantage).

## Comparison: Windows Hello PIN vs pinauth

| Property | Windows Hello (typical) | pinauth (this project) |
|----------|-------------------------|-------------------------|
| Secret length | Short PIN | Short PIN (configurable) |
| Storage | TPM-sealed key | Software KDF hash on disk |
| Device-bound | Yes | No (v1) |
| Offline brute force | Hardware limited | Limited only by KDF + FDE |
| Admin / UAC | Separate | `sudo` never uses PIN by default |
| “Stronger than password” marketing | Architecture claim | **We do not claim this** |

**Correct marketing line for pinauth:**

> “A local unlock PIN with lockout, separate from your account password — not a replacement for a strong password or disk encryption.”

## Secure defaults (shipped)

These are the **package** defaults. Apply with `sudo pinauth harden`.
Downstream users may loosen them via `pinauth config set`.

| Setting | Default | Rationale |
|---------|---------|-----------|
| PIN length | **6** | 1e6 space vs 1e5 for 5 digits |
| KDF | **argon2id** | Memory-hard; better offline resistance than PBKDF2 |
| Max failures | **5** | Balance UX vs spray |
| Lockout | **900 s (15 min)** | Stricter than “3 minutes for demos” |
| Progressive lockout | **on** | Escalates after repeated lockouts (cap 1 h) |
| Weak PIN rejection | **on** | Blocks 123456, years, sequences |
| PIN ≠ password check | **on** (at enroll) | Stops using the account password as PIN |
| Rehash on login | **on** | Upgrades outdated hashes after successful unlock |
| faillock sync | **on** (`harden`) | Aligns pam_faillock with pinauth timers |
| Password fallback | **on** | Recovery if PIN forgotten; `harden --pin-only` disables |
| Deny root | **on** | Root must not use short PIN |
| Autologin helper | **not installed** | Convenience ≠ secure default |
| PAM enable | **opt-in** | Installing the package does not rewrite PAM until `pinauth enable` |
| sudo PAM | **never touched** | Hard rule; `doctor`/`harden` scan forbidden services |

### One-shot hardening

```bash
sudo pacman -S python-argon2-cffi   # Arch/CachyOS
sudo pinauth harden                # secure config + perms + faillock
sudo pinauth set -u "$USER"        # re-enroll under current KDF
sudo pinauth doctor -u "$USER"
```

Optional stricter mode (PIN only, no password fallback on enabled services):

```bash
sudo pinauth harden --pin-only
sudo pinauth enable --target plasma --pin-only
```

Keep a root TTY open when testing PIN-only mode.

## Hardening checklist (`pinauth doctor`)

The doctor command reports:

- [ ] PIN enrolled
- [ ] PAM targets enabled (and which)
- [ ] Config matches secure baseline (or user overrides)
- [ ] **LUKS/FDE detected?** (warn if not)
- [ ] PIN length &lt; 6? (warn)
- [ ] Lockout &lt; 300s? (warn)
- [ ] Password fallback off? (info)
- [ ] Hash file permissions `root:root 0600`
- [ ] Failcounter dir permissions
- [ ] `sudo` stack does **not** include `pam_pinauth`

## Cryptography

### Argon2id (default)

```
argon2id$v=19$m=65536,t=3,p=1$<salt_b64>$<hash_b64>
```

Parameters are stored in the record so older hashes remain verifiable after config changes.

### PBKDF2-SHA256 (legacy / constrained)

```
pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>
```

Default iterations if selected: **600000**.

Verification uses **constant-time** compare (`hmac.compare_digest` / `CRYPTO_memcmp` style).

## Privileged verification boundary

Display managers usually call PAM as root, but Plasma's screen locker calls PAM
as the logged-in user. PIN hashes and lockout state must remain root-only, so
`pam_pinauth.so` passes the authentication token to
`/usr/lib/pinauth/verify-helper`.

The helper is a small root-owned setuid C program. It:

1. Allows a non-root caller to authenticate only its own account.
2. Rejects root and invalid account names.
3. Clears the caller-controlled environment and closes inherited file descriptors.
4. Establishes root IDs and executes only the fixed root-owned verifier.
5. Starts Python in isolated mode.

`pinauth doctor` checks the helper owner, mode `4755`, verifier permissions, and
whether the installed PAM module references the helper. Do not make PIN hashes
or lockout files user-readable as a workaround for wake-unlock failures.

## Lockout design

Two layers (recommended when enabling):

1. **pinauth** internal counter — `/var/lib/pinauth/faillock/<user>.fail`
2. **pam_faillock** — distro account lockout (if present in the PAM stack)

Progressive mode (default on):

| Lockout streak | Duration |
|----------------|----------|
| 1st | `LOCKOUT_SECONDS` |
| 2nd | `2 * LOCKOUT_SECONDS` |
| 3rd+ | `min(4 * LOCKOUT_SECONDS, 3600)` |

Clear with: `sudo pinauth unlock -u USER`

## PAM integration rules

1. **`auth sufficient pam_pinauth.so`** before `pam_unix` when fallback is allowed.
2. If `ALLOW_PASSWORD_FALLBACK=0`, use **`auth required pam_pinauth.so`** and do **not** fall through to `pam_unix` for that service (document carefully — easy to lock yourself out).
3. Never add pinauth to: `sudo`, `su`, `polkit-1`, `sshd` (unless user forces with `--i-know-what-im-doing`).
4. Enable is **idempotent** and **backs up** vendor files under `/etc/security/pinauth/backups/`.

## UI package notes (Plasma)

- Greeter UIs that embed QML in the binary (Plasma Login Manager) **cannot** get a custom keypad without forking the greeter.
- Lock screen may override shell QML **only** via a **complete** shell package copy (partial override blacks out the desktop).
- Installer must refuse partial shells; include `metadata.json` + full contents.

## Reporting issues

Security bugs: open a private report / GH security advisory once the repo is public. Do not file lockout bypasses as “features.”
