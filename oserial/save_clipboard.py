from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
import os
import re
import subprocess

from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR
from .exports import _EXPORTERS, format_report
from .ui_primitives import err, info, ok, warn

# ═══════════════════════════════════════════════════════════════
# Save / clipboard
# ═══════════════════════════════════════════════════════════════


def _safe_name(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", label or "report")[:60]

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_asked(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    _write_asked(target, result)

def _write_asked(target: Path, result: str) -> None:
    """Never replaces a file without a yes."""
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8", errors="replace")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(reports: List[Dict[str, Any]], label: str = "") -> None:
    if not reports:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    print(f"  {color('[5]', C.GREEN)}  SARIF 2.1.0")
    print(f"  {color('[6]', C.GREEN)}  HTML")
    fmt_ch = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    fmt = {"1": "txt", "2": "md", "3": "json", "4": "csv", "5": "sarif", "6": "html"}.get(fmt_ch, "txt")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "oserial-" + _safe_name(label or reports[0].get("label") or reports[0].get("root") or "report") + "-" + ts
    ext = _EXPORTERS[fmt][1]
    data = format_report(reports, fmt)
    offer_save(data, base + ext, ask_first=False)

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    if input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    # a packaged program carries its own libraries, which other programs must not load
    env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
    if "LD_LIBRARY_PATH_ORIG" in env:
        env["LD_LIBRARY_PATH"] = env.pop("LD_LIBRARY_PATH_ORIG")
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
        try:
            # it stays in the background and would keep a pipe open
            subprocess.run(cmd, input=result.encode("utf-8", "replace"), check=True, timeout=5, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            continue
        ok("Copied to clipboard.")
        return
    err("Clipboard unavailable (need wl-copy, xclip, or xsel).")
