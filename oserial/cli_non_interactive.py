from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import argparse
import json
import sys

from .identity_constants import __edition__, __version__
from .accepted import load_accepted, split_accepted
from .blob_orchestrator import analyze_blob, blob_size, load_blob_input
from .colour_design_system import set_no_color
from .config import CONFIG, CONFIG_PROBLEMS
from .demo_selftest import run_demo
from .exports import _EXPORTERS, format_for, format_report
from .finding_model import SEVERITIES, filter_findings, finding, plain, sev_at_least, sev_label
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
  OSerial --scan ./myproject --accept accepted.json -o report.html
  OSerial --list-rules
  OSerial --demo

exit code: 0 done, 1 error or nothing that could be judged, 2 --fail-on reached or wrong option
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", errors="replace")
            print("[+] written " + str(p) + " (" + str(p.stat().st_size) + " bytes)", file=sys.stderr)
        except OSError as e:
            print("[ERROR] cannot write " + str(out) + ": " + str(e), file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _apply_min_sev(rep: Dict[str, Any], minimum: str) -> Dict[str, Any]:
    """Shows less; the grade stays that of all findings."""
    if not minimum or minimum == "info":
        return rep
    rep = dict(rep)
    rep["findings"] = filter_findings(rep.get("findings", []), minimum)
    return rep

def _set_aside_accepted(reports: List[Dict[str, Any]], path: str) -> None:
    entries = load_accepted(path)
    everything = [dict(f, target=rep.get("label") or "") for rep in reports for f in rep["findings"]]
    for note in split_accepted(everything, entries)[2]:
        print("[!] " + note, file=sys.stderr)
    for rep in reports:
        for f in rep["findings"]:
            f["target"] = rep.get("label") or ""
        kept, accepted, _ = split_accepted(rep["findings"], entries)
        for f in rep["findings"]:
            del f["target"]
        rep["findings"], rep["accepted"] = kept, accepted
        rep["grade"] = compute_grade(kept, judged=rep["grade"]["score"] is not None)

def _fail_on_rc(reports: List[Dict[str, Any]], fail_on: Optional[str]) -> int:
    if not fail_on:
        return 0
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
                     help="report format (txt|md|json|csv|sarif|html); default: by the name of --output, else coloured text")
    out.add_argument("-o", "--output", help="write report to file")
    out.add_argument("--min-severity", metavar="SEV",
                     choices=SEVERITIES, help="hide findings below this severity")
    out.add_argument("--fail-on", metavar="SEV", choices=SEVERITIES,
                     help="exit 2 if any finding ≥ SEV (CI gate)")
    out.add_argument("-q", "--quiet", action="store_true", help="hide info-level findings")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    out.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    misc = parser.add_argument_group("misc")
    misc.add_argument("--list-rules", action="store_true", help="list detection rules and exit")
    misc.add_argument("--demo", action="store_true", help="run synthetic self-test and exit")
    misc.add_argument("--keep-demo", action="store_true", help="with --demo, keep temp files")
    misc.add_argument("--max-blob-mb", type=int, help="blob size limit in MiB")
    misc.add_argument("--show-opcodes", action="store_true", help="include pickle opcode listing")
    misc.add_argument("--version", action="version",
                      version="OSerial " + __version__ + " — " + __edition__)
    args = parser.parse_args(argv)
    if not (args.blob is not None or args.data is not None or args.hex_data is not None or args.scan is not None or args.list_rules or args.demo):
        parser.error("nothing to do: give --blob, --data, --hex, --scan, --list-rules or --demo")
    if args.max_blob_mb is not None and args.max_blob_mb < 1:
        parser.error("--max-blob-mb must be at least 1")
    if args.output and not args.format:
        args.format = format_for(args.output)
    for problem in CONFIG_PROBLEMS:
        print("[!] " + problem, file=sys.stderr)

    if args.no_color:
        set_no_color(True)
    if args.max_blob_mb:
        CONFIG["max_blob_mb"] = args.max_blob_mb
    if args.show_opcodes:
        CONFIG["show_opcodes"] = True
    min_sev = args.min_severity or ("low" if args.quiet else CONFIG.get("min_severity", "info"))

    # ── list rules ──
    if args.list_rules:
        rules = list_rules()
        if args.format == "json":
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
            "grade": compute_grade([], judged=False),
        }], args.format or "txt"), args.output)

    # ── demo ──
    if args.demo:
        reps, wrong = run_demo(keep=args.keep_demo)
        rc = 0
        if args.format:
            rc = _emit(format_report([_apply_min_sev(r, min_sev) for r in reps], args.format), args.output)
        return rc or (1 if wrong else _fail_on_rc(reps, args.fail_on))

    reports: List[Dict[str, Any]] = []

    # ── blob ──
    for label, given in ((args.blob, {"path": args.blob}), ("data-b64", {"data_b64": args.data}), ("data-hex", {"hex_str": args.hex_data})):
        if next(iter(given.values())) is None:
            continue
        try:
            data = load_blob_input(**given)
        except (OSError, ValueError) as e:
            print("[ERROR] " + plain(e), file=sys.stderr); return 1
        reports.append(analyze_blob(data, label=label, fmt_hint=args.format_hint, size=blob_size(args.blob) if label == args.blob else 0))

    # ── scan ──
    if args.scan is not None:
        rep = scan_tree(args.scan)
        if rep.get("error"):
            print("[ERROR] " + rep["error"], file=sys.stderr); return 1
        reports.append(rep)

    if args.accept:
        try:
            _set_aside_accepted(reports, args.accept)
        except (OSError, ValueError) as e:
            print("[ERROR] " + str(e), file=sys.stderr); return 1
    shown = [_apply_min_sev(rep, min_sev) for rep in reports]

    # ── emit ──
    rc = 0
    if args.format:
        rc = _emit(format_report(shown, args.format), args.output)
    else:
        for rep in shown:
            if rep.get("kind") == "blob":
                render_blob_report(rep, verbose=not args.quiet)
            else:
                render_scan_report(rep, verbose=not args.quiet)
    return rc or _fail_on_rc(reports, args.fail_on) or (1 if any(rep["grade"]["score"] is None for rep in reports) else 0)
