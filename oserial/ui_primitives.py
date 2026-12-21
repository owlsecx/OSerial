from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, List, Optional
import sys
import textwrap
import threading
import time

from .identity_constants import __author__, __edition__, __version__, __website__
from .colour_design_system import C, _strip_ansi, color, no_color, terminal_width

# ═══════════════════════════════════════════════════════════════
# UI primitives
# ═══════════════════════════════════════════════════════════════


def banner() -> None:
    w = terminal_width()
    art = r"""
  ██████╗ ███████╗███████╗██████╗ ██╗ █████╗ ██╗
 ██╔═══██╗██╔════╝██╔════╝██╔══██╗██║██╔══██╗██║
 ██║   ██║███████╗█████╗  ██████╔╝██║███████║██║
 ██║   ██║╚════██║██╔══╝  ██╔══██╗██║██╔══██║██║
 ╚██████╔╝███████║███████╗██║  ██║██║██║  ██║███████╗
  ╚═════╝ ╚══════╝╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═╝╚══════╝"""
    print(color(art, C.CYAN))
    print(color(f"  Insecure Deserialization Auditor  v{__version__} — {__edition__}", C.MAGENTA + C.BOLD))
    print(color("  Java │ Pickle │ PHP │ .NET │ ViewState │ Ruby │ YAML │ Node │ Sinks", C.WHITE))
    print()
    print(
        color("  Author  : ", C.DIM) + color(__author__, C.CYAN) +
        color("   │   Website : ", C.DIM) + color(__website__, C.CYAN)
    )
    print(color("  Static analysis only — never deserializes untrusted data.", C.DIM))
    print(color("─" * min(w, 70), C.CYAN))
    print()

class Spinner:
    """Threaded terminal spinner used around long-running scans."""
    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label: str = "working") -> None:
        self.label = label
        self._stop = threading.Event()
        self._t: Optional[threading.Thread] = None
        self.t0 = time.time()

    def _run(self) -> None:
        i = 0
        while not self._stop.is_set():
            frame = self.FRAMES[i % len(self.FRAMES)]
            msg = self.label + " " + format(time.time() - self.t0, "4.1f") + "s"
            sys.stdout.write("\r  " + color(frame, C.CYAN) + " " + color(msg, C.DIM))
            sys.stdout.flush(); i += 1; time.sleep(0.1)

    def __enter__(self) -> "Spinner":
        if not no_color() and sys.stdout.isatty():
            self._t = threading.Thread(target=self._run, daemon=True); self._t.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._stop.set()
        if self._t:
            self._t.join(timeout=1)
            sys.stdout.write("\r" + " " * 60 + "\r"); sys.stdout.flush()


def stamp(utc: bool = False) -> str:
    dt = datetime.now(timezone.utc) if utc else datetime.now()
    return dt.strftime("%Y-%m-%d %H:%M:%S")

def _pad(s: str, width: int) -> str:
    """Left-justify a possibly-coloured string to a visible width."""
    vis = len(_strip_ansi(s))
    return s + " " * max(0, width - vis)

def table(headers: List[str], rows: List[List[str]], max_col: int = 48) -> None:
    """Render an ANSI-aware table with per-column widths."""
    cells = [[str(c) if len(_strip_ansi(str(c))) <= max_col
              else _strip_ansi(str(c))[:max_col - 1] + "…" for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in cells:
        for i, c in enumerate(r):
            if i < len(widths):
                widths[i] = max(widths[i], len(_strip_ansi(c)))
    line = "  " + "  ".join(_pad(color(h, C.BOLD), widths[i]) for i, h in enumerate(headers))
    print(line)
    print(color("  " + "─" * min(sum(widths) + 2 * (len(widths) - 1), terminal_width() - 4), C.DIM))
    for r in cells:
        print("  " + "  ".join(_pad(c, widths[i]) for i, c in enumerate(r) if i < len(widths)))

def wrap_print(text: str, indent: int = 6, clr: str = C.DIM) -> None:
    width = max(40, min(terminal_width(), 100) - indent - 2)
    for ln in textwrap.wrap(text, width=width) or [""]:
        print(" " * indent + color(ln, clr))
def print_header(title: str) -> None:
    w = min(terminal_width(), 70)
    print()
    print(color("─" * w, C.CYAN))
    print(color(f"  ◈  {title}", C.BOLD + C.CYAN))
    print(color("─" * w, C.CYAN))

def section(title: str) -> None:
    print()
    print(color(f"  ┌─ {title}", C.YELLOW + C.BOLD))

def ok(msg: str)   -> None: print(f"  {color('[✔]', C.GREEN)} {color(msg, C.WHITE)}")
def err(msg: str)  -> None: print(f"  {color('[✘]', C.RED + C.BOLD)} {color(msg, C.WHITE)}")
def warn(msg: str) -> None: print(f"  {color('[!]', C.ORANGE)} {color(msg, C.ORANGE)}")
def info(msg: str) -> None: print(f"  {color('[*]', C.YELLOW)} {color(msg, C.DIM)}")
def hint(msg: str) -> None: print(f"  {color('[→]', C.BLUE)} {color(msg, C.DIM)}")

def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        v = input(color(f"  [»] {prompt}{suffix}: ", C.CYAN)).strip()
    except EOFError:
        v = ""
    return v or default
