"""Run pinauth commands (user or elevated via pkexec + polkit)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path


def project_src() -> Path:
    return Path(__file__).resolve().parents[1]


def resolve_pinauth_binary() -> str | None:
    """Return path to a real pinauth executable suitable for pkexec."""
    candidates = [
        "/usr/bin/pinauth",
        "/usr/local/bin/pinauth",
    ]
    which = shutil.which("pinauth")
    if which:
        candidates.append(which)

    for path in candidates:
        if not path:
            continue
        p = Path(path)
        if not p.is_file() or not os.access(p, os.X_OK):
            continue
        # Skip broken user wrappers that only wrap python -c from a deleted tree
        try:
            text = p.read_text(encoding="utf-8", errors="replace")[:200]
            if text.startswith("#!") and "Projects/pinauth" in text and not Path(
                "/usr/bin/pinauth"
            ).is_file():
                # dev wrapper is fine if project exists
                pass
        except OSError:
            pass
        return str(p.resolve() if p.exists() else p)
    return None


def pinauth_argv_base() -> list[str]:
    """Prefer installed pinauth, else run from this source tree."""
    binary = resolve_pinauth_binary()
    if binary:
        return [binary]
    return [
        sys.executable,
        "-c",
        (
            "import sys; sys.path.insert(0, %r); from pinauth.cli import main; "
            "sys.argv = ['pinauth'] + sys.argv[1:]; raise SystemExit(main())"
        )
        % str(project_src()),
    ]


def _build_user_cmd(args: list[str]) -> list[str]:
    base = pinauth_argv_base()
    if len(base) >= 3 and base[1] == "-c":
        code = (
            "import sys; sys.path.insert(0, %r); from pinauth.cli import main; "
            "sys.argv = ['pinauth'] + %r; raise SystemExit(main())"
        ) % (str(project_src()), args)
        return [sys.executable, "-c", code]
    return base + args


def _build_root_cmd(args: list[str]) -> list[str]:
    """
    Elevate with pkexec against /usr/bin/pinauth when possible so polkit
    shows a normal “PIN unlock settings” dialog (org.pinauth.manage).
    """
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return []

    # Prefer the system binary registered in org.pinauth.policy
    system_bin = "/usr/bin/pinauth"
    if Path(system_bin).is_file() and os.access(system_bin, os.X_OK):
        return [pkexec, system_bin] + args

    # Fallback: whatever pinauth we can find (may show generic pkexec message)
    binary = resolve_pinauth_binary()
    if binary and Path(binary).is_file():
        # pkexec requires absolute path
        abs_bin = str(Path(binary).resolve())
        return [pkexec, abs_bin] + args

    # Last resort: run via env + python (works without system install; uglier dialog)
    return [
        pkexec,
        "env",
        f"PATH={os.environ.get('PATH', '/usr/bin')}",
        f"PYTHONPATH={project_src()}",
        sys.executable,
        "-c",
        (
            "import sys; sys.path.insert(0, %r); from pinauth.cli import main; "
            "sys.argv=['pinauth']+%r; raise SystemExit(main())"
        )
        % (str(project_src()), args),
    ]


def run_pinauth(
    args: list[str],
    *,
    root: bool = False,
    input_text: str | None = None,
    timeout: int = 180,
) -> tuple[int, str]:
    """
    Run pinauth with args (without the program name).
    Returns (exit_code, combined output).
    """
    if root:
        cmd = _build_root_cmd(args)
        if not cmd:
            return (
                1,
                "Administrator access is not available (pkexec/polkit missing).\n"
                "Install the “polkit” package, or run from a terminal: sudo pinauth …",
            )
    else:
        cmd = _build_user_cmd(args)

    env = {
        **os.environ,
        "PYTHONPATH": str(project_src())
        + os.pathsep
        + os.environ.get("PYTHONPATH", ""),
    }
    # Ensure GUI auth agent can talk to the session
    for key in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"):
        if key in os.environ:
            env[key] = os.environ[key]

    try:
        r = subprocess.run(
            cmd,
            input=input_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=env,
        )
        out = (r.stdout or "") + (r.stderr or "")
        # Friendly message if user dismissed the password dialog
        if r.returncode != 0 and not out.strip():
            if root:
                out = (
                    "Permission was not granted (password dialog cancelled?), "
                    "or the admin action failed."
                )
        return r.returncode, out.strip()
    except subprocess.TimeoutExpired:
        return 1, "The request took too long (password dialog timed out?)."
    except FileNotFoundError:
        return 1, "Could not find pinauth or pkexec. Is pinauth installed?"
    except Exception as e:
        return 1, f"Failed to run command: {e}"
