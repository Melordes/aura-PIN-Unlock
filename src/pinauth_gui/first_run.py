"""First-run wizard and small GUI preferences store."""
from __future__ import annotations

import os
from configparser import ConfigParser
from pathlib import Path


def config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    d = base / "pinauth"
    d.mkdir(parents=True, exist_ok=True)
    return d


def gui_config_path() -> Path:
    return config_dir() / "gui.conf"


def load_gui_config() -> ConfigParser:
    cfg = ConfigParser()
    p = gui_config_path()
    if p.is_file():
        cfg.read(p)
    if "gui" not in cfg:
        cfg["gui"] = {}
    return cfg


def save_gui_config(cfg: ConfigParser) -> None:
    with gui_config_path().open("w", encoding="utf-8") as f:
        cfg.write(f)
    try:
        gui_config_path().chmod(0o600)
    except OSError:
        pass


def is_first_run_pending() -> bool:
    cfg = load_gui_config()
    return cfg.get("gui", "first_run_done", fallback="0") not in ("1", "true", "yes")


def mark_first_run_done() -> None:
    cfg = load_gui_config()
    cfg["gui"]["first_run_done"] = "1"
    save_gui_config(cfg)


def should_show_wizard(pin_feature_already_on: bool = False) -> bool:
    """Show wizard only once, and skip if already fully set up."""
    if pin_feature_already_on:
        # Don't nag people who already use PIN unlock
        if is_first_run_pending():
            mark_first_run_done()
        return False
    return is_first_run_pending()
