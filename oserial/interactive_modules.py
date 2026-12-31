from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import sys

from .identity_constants import __author__, __edition__, __version__, __website__
from .blob_orchestrator import analyze_blob, blob_size, load_blob_input
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .exports import report_to_txt
from .finding_model import REFS, SEVERITIES, _SEV_RANK, sev_label
from .format_detection import FORMATS
from .renderers import render_blob_report, render_scan_report
from .save_clipboard import _safe_name, offer_clipboard, offer_export
from .source_sink_scanner import list_rules, scan_tree
from .ui_primitives import Spinner, ask, err, hint, info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# Interactive modules
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {"reports": []}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["reports"] = [rep]

def _remember_many(reps: List[Dict[str, Any]]) -> None:
    _LAST["reports"] = list(reps)

def module_blob_file() -> None:
    print_header("Inspect Serialized Blob — File")
    path = ask("Path to blob file")
    if not path:
        err("No path given."); return
    fmt = ask("Format hint (auto/java/pickle/php/dotnet-bf/viewstate/ruby/yaml/node/json-poly)", "auto").lower()
    if fmt != "auto" and fmt not in FORMATS:
        err("Unknown format: " + fmt); return
    try:
        data = load_blob_input(path=path)
    except (OSError, ValueError) as e:
        err(str(e)); return
    with Spinner("analyzing blob"):
        rep = analyze_blob(data, label=path, fmt_hint=fmt, size=blob_size(path))
    _remember(rep)
    render_blob_report(rep)
    offer_export([rep], label=_safe_name(Path(path).name))
    offer_clipboard(report_to_txt([rep]))

def module_blob_paste() -> None:
    print_header("Inspect Serialized Blob — Paste / Base64 / Hex")
    print(f"  {color('[1]', C.GREEN)}  Base64 string")
    print(f"  {color('[2]', C.GREEN)}  Hex string")
    print(f"  {color('[3]', C.GREEN)}  Raw text / PHP serialize / YAML")
    ch = ask("Input type", "1")
    print()
    hint("End with a single line containing only END")
    buf: List[str] = []
    while True:
        line = input()
        if line.strip() == "END":
            break
        buf.append(line)
    text = "\n".join(buf).strip()
    if not text:
        err("No input."); return
    try:
        if ch == "2":
            data = load_blob_input(hex_str=text)
        elif ch == "3":
            data = text.encode("utf-8", errors="surrogateescape")
        else:
            data = load_blob_input(data_b64=text)
    except ValueError as e:
        err(str(e)); return
    with Spinner("analyzing"):
        rep = analyze_blob(data, label="pasted")
    _remember(rep)
    render_blob_report(rep)
    offer_export([rep], label="pasted")

def module_scan() -> None:
    print_header("Source-Code Sink Scanner")
    path = ask("Project directory (or single file)", ".")
    if not path:
        err("No path."); return
    with Spinner("scanning " + path):
        rep = scan_tree(path)
    _remember(rep)
    render_scan_report(rep)
    if rep.get("error"):
        return
    offer_export([rep], label=_safe_name(Path(path).name or "scan"))
    offer_clipboard(report_to_txt([rep]))

def module_demo() -> None:
    reps, _ = run_demo(keep=False)
    _remember_many(reps)
    offer_export(reps, label="demo")

def module_list_rules() -> None:
    print_header("Detection Rules")
    rows = []
    for r in list_rules():
        rows.append([
            sev_label(r["severity"]),
            color(r["id"], C.CYAN),
            color(",".join(r["langs"]), C.DIM),
            color(r["title"], C.WHITE),
        ])
    table(["Severity", "Rule ID", "Langs", "Title"], rows, max_col=60)
    info("Total rules: " + str(len(rows)))

def module_last_export() -> None:
    print_header("Re-export Last Report")
    if not _LAST["reports"]:
        warn("No report in memory — run an inspection first."); return
    offer_export(_LAST["reports"])

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k]), C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                elif isinstance(cur, int):
                    nv = int(v)
                    if nv < 1:
                        raise ValueError("must be ≥ 1")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
            if k == "min_severity" and CONFIG[k] not in _SEV_RANK:
                err("min_severity must be one of " + ", ".join(SEVERITIES))
                CONFIG[k] = cur
                continue
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OSerial")
    print()
    info(f"Version : {__version__} — {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Python  : {sys.version.split()[0]}")
    print()
    section("What it does")
    wrap_print("(A) Blob inspector — statically identifies Java / Pickle / PHP / .NET / "
               "ViewState / Ruby / YAML / node-serialize without executing them.", indent=4)
    wrap_print("(B) Source scanner — flags unsafe sinks (pickle.loads, ObjectInputStream, "
               "unserialize, BinaryFormatter, Marshal.load, …).", indent=4)
    print()
    section("Safety / Ethics")
    wrap_print("OSerial NEVER calls pickle.loads, yaml.load, unserialize, Marshal.load, "
               "or BinaryFormatter.Deserialize. Use only on data/code you are authorized to assess.",
               indent=4, clr=C.ORANGE)
    print()
    section("References")
    for k in ("owasp", "cwe502", "ysoserial", "ysonet", "phpggc", "jep290"):
        print(f"  │ {k:<10} {color(REFS[k], C.DIM)}")
    print()
    hint("CWE-502 · MITRE ATT&CK T1190 / T1203 / T1059")
