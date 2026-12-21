from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import argparse
import json
import sys

from .identity_constants import __edition__, __version__
from .blob_orchestrator import analyze_blob, load_blob_input
from .colour_design_system import set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .exports import _EXPORTERS, format_report
from .finding_model import SEVERITIES, _SEV_RANK, filter_findings, finding, sev_at_least, sev_label
from .format_detection import FORMATS
from .grading import compute_grade
from .renderers import render_blob_report, render_scan_report
from .source_sink_scanner import list_rules, scan_tree
from .ui_primitives import info, table

# ═══════════════════════════════════════════════════════════════
# CLI mode
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OSerial --blob sample.ser
  OSerial --data "gASV..." --format json -o out.json
  OSerial --scan ./myproject --min-severity high --fail-on critical
  OSerial --blob x.ser --format sarif -o out.sarif
  OSerial --list-rules
  OSerial --demo
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print("[+] written " + str(p) + " (" + str(p.stat().st_size) + " bytes)", file=sys.stderr)
        except OSError as e:
            print("[ERROR] cannot write " + str(out) + ": " + str(e), file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _apply_min_sev(rep: Dict[str, Any], minimum: str) -> Dict[str, Any]:
    if not minimum or minimum == "info":
        return rep
    rep = dict(rep)
    rep["findings"] = filter_findings(rep.get("findings", []), minimum)
    rep["grade"] = compute_grade(rep["findings"])
    return rep

def _fail_on_rc(reports: List[Dict[str, Any]], fail_on: Optional[str]) -> int:
    if not fail_on:
        return 0
    if fail_on not in _SEV_RANK:
        print("[ERROR] --fail-on must be one of " + ", ".join(SEVERITIES), file=sys.stderr)
        return 1
    for rep in reports:
        for f in rep.get("findings", []):
            if sev_at_least(f["severity"], fail_on):
                print("[FAIL] finding at or above " + fail_on + ": " + f["rule"] + " — " + f["title"],
                      file=sys.stderr)
                return 2
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OSerial", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OSerial — offline insecure deserialization auditor "
                    "(blob inspector + source sink scanner). "
                    "Never deserializes untrusted data.")
    src = parser.add_argument_group("input")
    src.add_argument("--blob", metavar="FILE", help="serialized blob file ('-' = stdin)")
    src.add_argument("--data", metavar="B64", help="base64-encoded blob")
    src.add_argument("--hex", dest="hex_data", metavar="HEX", help="hex-encoded blob")
    src.add_argument("--scan", metavar="DIR", help="scan source tree / file for unsafe sinks")
    src.add_argument("--format-hint", metavar="FMT", default="auto",
                     choices=["auto"] + sorted(f for f in FORMATS if f not in ("text", "unknown")),
                     help="force blob format (default: auto)")
    out = parser.add_argument_group("output")
    out.add_argument("--format", choices=list(_EXPORTERS), default=None,
                     help="report format (txt|md|json|csv|sarif); default: coloured text")
    out.add_argument("-o", "--output", help="write report to file")
    out.add_argument("--min-severity", metavar="SEV",
                     choices=SEVERITIES, help="hide findings below this severity")
    out.add_argument("--fail-on", metavar="SEV", choices=SEVERITIES,
                     help="exit 2 if any finding ≥ SEV (CI gate)")
    out.add_argument("-q", "--quiet", action="store_true", help="hide info-level findings")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    misc = parser.add_argument_group("misc")
    misc.add_argument("--list-rules", action="store_true", help="list detection rules and exit")
    misc.add_argument("--demo", action="store_true", help="run synthetic self-test and exit")
    misc.add_argument("--keep-demo", action="store_true", help="with --demo, keep temp files")
    misc.add_argument("--max-blob-mb", type=int, help="blob size limit in MiB")
    misc.add_argument("--show-opcodes", action="store_true", help="include pickle opcode listing")
    misc.add_argument("--version", action="version",
                      version="OSerial " + __version__ + " — " + __edition__)
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.max_blob_mb:
        CONFIG["max_blob_mb"] = max(1, args.max_blob_mb)
    if args.show_opcodes:
        CONFIG["show_opcodes"] = True
    min_sev = args.min_severity or ("low" if args.quiet else CONFIG.get("min_severity", "info"))

    # ── list rules ──
    if args.list_rules:
        rules = list_rules()
        if args.format == "json" or (args.output and str(args.output).endswith(".json")):
            return _emit(json.dumps({"tool": "OSerial", "rules": rules}, indent=2), args.output)
        if not args.output and args.format is None:
            rows = [[sev_label(r["severity"]), r["id"], ",".join(r["langs"]), r["title"]] for r in rules]
            table(["Severity", "Rule", "Langs", "Title"], rows)
            info("Total: " + str(len(rules)))
            return 0
        return _emit(format_report([{
            "kind": "scan", "root": "(rules)", "files_scanned": 0,
            "findings": [finding("sink", r["id"], r["severity"], r["title"],
                                 location=",".join(r["langs"]), cwe=r["cwe"], mitre=r["mitre"])
                         for r in rules],
            "grade": compute_grade([]),
        }], args.format or "txt"), args.output)

    # ── demo ──
    if args.demo:
        reps = run_demo(keep=args.keep_demo)
        reps = [_apply_min_sev(r, min_sev) for r in reps]
        if args.format or args.output:
            rc = _emit(format_report(reps, args.format or "txt"), args.output)
        else:
            rc = 0
        return rc or _fail_on_rc(reps, args.fail_on)

    reports: List[Dict[str, Any]] = []

    # ── blob ──
    if args.blob or args.data or args.hex_data:
        try:
            data = load_blob_input(path=args.blob, data_b64=args.data, hex_str=args.hex_data)
        except (OSError, ValueError, FileNotFoundError) as e:
            print("[ERROR] " + str(e), file=sys.stderr); return 1
        label = args.blob or ("data-b64" if args.data else "data-hex")
        rep = analyze_blob(data, label=label, fmt_hint=args.format_hint)
        rep = _apply_min_sev(rep, min_sev)
        reports.append(rep)

    # ── scan ──
    if args.scan:
        rep = scan_tree(args.scan)
        if rep.get("error"):
            print("[ERROR] " + rep["error"], file=sys.stderr); return 1
        rep = _apply_min_sev(rep, min_sev)
        reports.append(rep)

    if not reports:
        parser.print_help()
        return 0

    # ── emit ──
    rc = 0
    if args.format or args.output:
        rc = _emit(format_report(reports, args.format or "txt"), args.output)
    else:
        for rep in reports:
            if rep.get("kind") == "blob":
                render_blob_report(rep, verbose=not args.quiet)
            else:
                render_scan_report(rep, verbose=not args.quiet)
    return rc or _fail_on_rc(reports, args.fail_on)
