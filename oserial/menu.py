from __future__ import annotations

import sys
import time

from .identity_constants import __website__
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_blob_file, module_blob_paste, module_demo, module_last_export, module_list_rules, module_scan, module_settings
from .ui_primitives import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# Main menu
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Inspect Blob (file)",   "auto-detect + unwrap layers"),
    ("2",  C.GREEN,   "Inspect Blob (paste)",  "base64 / hex / raw text"),
    ("3",  C.CYAN,    "Scan Source Tree",      "unsafe sinks across languages"),
    ("4",  C.CYAN,    "List Rules",            "blob gadgets + source sinks"),
    ("5",  C.MAGENTA, "Run Demo / Self-Test",  "synthetic blobs + vuln tree"),
    ("6",  C.MAGENTA, "Re-export Last",        "TXT / MD / JSON / CSV / SARIF"),
    ("S",  C.YELLOW,  "Settings",              "limits, severity, save dir"),
    ("A",  C.YELLOW,  "About",                 "ethics, version, references"),
    ("X",  C.RED,     "Exit",                  ""),
]

_DISPATCH = {
    "1": module_blob_file,
    "2": module_blob_paste,
    "3": module_scan,
    "4": module_list_rules,
    "5": module_demo,
    "6": module_last_export,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
