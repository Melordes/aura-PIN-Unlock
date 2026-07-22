"""Turn technical pinauth output into plain-language summaries."""
from __future__ import annotations

import re


def summarize_status(raw: str) -> str:
    lines = raw.splitlines()
    enrolled = any("Enrolled: yes" in ln for ln in lines)
    length = _grab(lines, r"Length:\s*(.+)")
    lockout = _grab(lines, r"Lockout:\s*(.+)")
    pam = _grab(lines, r"PAM:\s*(.+)")
    fallback = _grab(lines, r"Fallback:\s*(.+)")

    bits = []
    if enrolled:
        bits.append("You already have a PIN set up.")
    else:
        bits.append("You don’t have a PIN yet — open the “My PIN” tab to create one.")

    if length:
        bits.append(f"PIN size: {length.replace('(exact)', '').strip()}.")

    if lockout:
        # "5 fails → 180s (progressive=1, cap=3600s)"
        m = re.search(r"(\d+)\s*fails\s*→\s*(\d+)s", lockout)
        if m:
            bits.append(
                f"After {m.group(1)} wrong tries, unlock is paused for about "
                f"{_human_seconds(int(m.group(2)))}."
            )

    if pam and "none" not in pam.lower():
        bits.append("PIN unlock is turned on for signing in and/or the lock screen.")
    elif pam:
        bits.append(
            "PIN unlock is not fully turned on yet — use “Turn on PIN unlock” on the Home tab."
        )

    if fallback and "yes" in fallback.lower():
        bits.append("Your normal password still works as a backup.")
    elif fallback and "no" in fallback.lower():
        bits.append("Only the PIN unlocks the screen (password backup is off).")

    bits.append("Your admin password (for installing software) is separate and unchanged.")
    return "\n\n".join(bits)


def summarize_doctor(raw: str) -> tuple[str, list[str], list[str]]:
    """
    Returns (headline, good_points, fix_points).
    """
    good: list[str] = []
    fix: list[str] = []
    for ln in raw.splitlines():
        s = ln.strip()
        if s.startswith("[OK]"):
            good.append(_friendly_check(s[4:].strip()))
        elif s.startswith("[WARN]"):
            fix.append(_friendly_check(s[6:].strip()))
        elif s.startswith("[INFO]"):
            low = s.lower()
            if "password fallback on" in low:
                good.append("Your regular password still works if you forget the PIN.")
            elif "argon2" in low and "not installed" in low:
                fix.append(
                    "Optional: install a stronger PIN storage library for extra safety."
                )
            elif "luks" in low or "fde" in low or "disk encryption" in low:
                fix.append(
                    "This computer’s disk may not be encrypted. "
                    "A short PIN is weaker if someone steals the hard drive."
                )
            elif "plasma pin" in low and "not installed" in low:
                fix.append(
                    "The on-screen number pad is not installed yet (optional, nicer unlock)."
                )

    if not fix:
        headline = "Everything looks good."
    elif len(fix) == 1:
        headline = "One thing could be improved."
    else:
        headline = f"{len(fix)} things could be improved."
    return headline, good, fix


def _friendly_check(msg: str) -> str:
    m = msg
    # strip leading punctuation
    m = re.sub(r"^[:\-\s]+", "", m)
    replacements = [
        (r"PIN enrolled for \S+", "A PIN is set up for your account."),
        (r"Hash uses argon2id", "Your PIN is stored with strong protection."),
        (r"Hash uses pbkdf2.*", "Your PIN is stored safely (a stronger method is available later)."),
        (r"PIN_LENGTH=(\d+) is short.*", r"Your PIN is only \1 digits — 6 or more is safer."),
        (r"LOCKOUT_SECONDS=(\d+) is short.*", lambda mo: f"Wrong-try pause is short ({_human_seconds(int(mo.group(1)))}). That’s fine for home use."),
        (r"Progressive lockout enabled", "Repeated wrong tries pause unlock for longer each time."),
        (r"Weak PIN rejection enabled", "Very simple PINs (like 123456) are blocked."),
        (r"PIN≠password check enabled.*", "Setup warns you not to reuse your main password as the PIN."),
        (r"Root PIN denied", "The administrator account cannot use a short PIN."),
        (r"PAM enabled on:.*", "PIN unlock is connected to login / lock screen."),
        (r"No PAM services enabled.*", "PIN unlock is not connected yet — turn it on from Home."),
        (r"sudo does not use pinauth", "Installing software still needs your full password (good)."),
        (r"sudo/su/sshd do not use pinauth", "Admin and remote login still use a full password (good)."),
        (r"No LUKS/FDE detected.*", "Disk encryption was not detected — important if the laptop can be stolen."),
        (r"pam_pinauth\.so installed", "Unlock support is installed on the system."),
        (r"Plasma PIN lock UI installed.*", "On-screen number pad is ready (lock with Super+L)."),
        (r"Plasma PIN UI not installed.*", "On-screen number pad not installed yet (optional)."),
        (r"faillock\.conf.*", "System wrong-try limits are configured."),
        (r"boot-keypad:.*", "Optional “PIN right after boot” helper is available."),
        (r"Store permissions look OK", "PIN data files are protected."),
        (r".*mode 0o\d+.*want 0700.*", "Some PIN files should be more private (Fix safety settings can help)."),
        (r".*mode 0700 — desktop status.*", "Status could not see your PIN yet — Fix safety settings upgrades the store."),
        (r".*want 0711.*", "PIN store permissions need a small fix (Fix safety settings)."),
    ]
    for pat, rep in replacements:
        if callable(rep):
            m2, n = re.subn(pat, rep, m, flags=re.I)
        else:
            m2, n = re.subn(pat, rep, m, flags=re.I)
        if n:
            return m2
    # fallback: clean jargon lightly
    m = m.replace("pam_pinauth.so", "unlock support")
    m = m.replace("PAM", "sign-in")
    m = m.replace("LUKS/FDE", "disk encryption")
    return m


def _human_seconds(sec: int) -> str:
    if sec < 60:
        return f"{sec} seconds"
    mins = sec // 60
    if mins == 1:
        return "1 minute"
    if mins < 60:
        return f"{mins} minutes"
    hours = mins // 60
    return f"{hours} hour" if hours == 1 else f"{hours} hours"


def _grab(lines: list[str], pattern: str) -> str | None:
    for ln in lines:
        m = re.search(pattern, ln)
        if m:
            return m.group(1).strip()
    return None


def explain_admin_prompt() -> str:
    return (
        "Your computer will ask for your normal account password "
        "(the one for system settings — not your PIN). "
        "That permission is only used to change unlock settings."
    )
