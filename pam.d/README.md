# PAM profile templates

These files are **reference fragments**. The supported way to enable pinauth is:

```bash
sudo pinauth enable --target plasma
```

which injects a managed block into the live `/etc/pam.d/*` files (with backup).

Do **not** ship a package script that blindly overwrites distro PAM stacks.
