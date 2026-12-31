from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import json

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# Configuration
# ═══════════════════════════════════════════════════════════════


_APP_DIR     = Path.home() / "OSerial"
_CONFIG_FILE = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "max_blob_mb":      16,
    "max_file_kb":      1024,
    "max_files":        20000,
    "max_layers":       8,
    "max_depth":        64,
    "follow_symlinks":  False,
    "skip_vendor":      True,
    "min_severity":     "info",
    "show_opcodes":     False,
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
}

CONFIG_PROBLEMS: List[str] = []

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("an object with settings is expected")
            for k, v in data.items():
                if k not in cfg:
                    CONFIG_PROBLEMS.append(f"unknown setting: {k}")
                elif type(v) is not type(cfg[k]) or isinstance(v, int) and not isinstance(v, bool) and v < 1:
                    CONFIG_PROBLEMS.append(f"{k}: {v!r} cannot be used, {cfg[k]!r} is")
                else:
                    cfg[k] = v
            if cfg["min_severity"] not in ("critical", "high", "medium", "low", "info"):
                CONFIG_PROBLEMS.append(f"min_severity: {cfg['min_severity']!r} cannot be used, 'info' is")
                cfg["min_severity"] = "info"
    except (OSError, ValueError) as e:
        CONFIG_PROBLEMS.append(f"{_CONFIG_FILE} not read, defaults are used: {e}")
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
