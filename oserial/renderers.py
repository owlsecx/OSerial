from __future__ import annotations

from typing import Any, Dict, List

from .colour_design_system import C, color
from .config import CONFIG
from .finding_model import _SEV_COLOR, plain, sev_label
from .grading import grade_line
from .source_sink_scanner import SINK_RULES
from .ui_primitives import err, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# Renderers
# ═══════════════════════════════════════════════════════════════


def render_findings(findings: List[Dict[str, Any]], show_info: bool = True) -> None:
    rows = []
    for f in findings:
        if not show_info and f["severity"] == "info":
            continue
        loc = f.get("location") or f.get("format") or ""
        if f.get("line"):
            loc = loc + ":" + str(f["line"])
        rows.append([
            sev_label(f["severity"]),
            color(f["rule"][:28], C.DIM),
            color(f["title"][:42], C.WHITE),
            color(loc if len(loc) <= 42 else "…" + loc[-41:], C.DIM),
        ])
    if not rows:
        ok("No findings at current severity threshold.")
        return
    table(["Severity", "Rule", "Title", "Location"], rows, max_col=42)
    print()
    for f in findings:
        if not show_info and f["severity"] == "info":
            continue
        if f["severity"] == "info" and f["rule"] == "layer":
            continue
        print(f"  {sev_label(f['severity'])} {color(f['title'], C.BOLD)}")
        if f.get("location"):
            print("      at: " + color(f["location"] + (f":{f['line']}" if f["line"] else ""), C.CYAN))
        if f.get("detail"):
            wrap_print(f["detail"], indent=6)
        if f.get("evidence"):
            wrap_print("evidence: " + f["evidence"], indent=6, clr=C.ORANGE)
        if f.get("fix"):
            wrap_print("fix: " + f["fix"], indent=6, clr=C.GREEN)
        tags = "  ".join(f.get("cwe", []) + f.get("mitre", []))
        if tags:
            wrap_print(tags, indent=6, clr=C.DIM)
        print()

def _render_accepted(rep: Dict[str, Any]) -> None:
    if rep.get("accepted"):
        section("Accepted, not counted")
        for f, e in rep["accepted"]:
            print(color(f"  │ {f['rule']}  {f['location'] or f['evidence']}{':' + str(f['line']) if f['line'] else ''}  ({plain(e['reason'])})", C.DIM))

def render_blob_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    print_header("Blob Inspection — " + plain(rep.get("label", "blob")))
    g = rep["grade"]
    print(f"  Format   : {color(rep['format_name'] + ' (' + rep['format'] + ')', C.CYAN)}")
    print(f"  Size     : {rep['size']:,} bytes"
          + ((" (truncated from " + f"{rep['original_size']:,}") + ")" if rep.get("truncated_input") else ""))
    print(f"  SHA-256  : {color(rep['sha256'], C.DIM)}")
    print(f"  Entropy  : {rep['entropy']}  printable={rep['printable']}")
    if rep.get("layers"):
        print(f"  Layers   : " + " → ".join(l["layer"] for l in rep["layers"]))
    print(f"  Grade    : {grade_line(g)}")
    print(f"  Findings : "
          + "  ".join(color(s[0].upper() + ":" + str(g["counts"].get(s, 0)), _SEV_COLOR[s])
                      for s in ("critical", "high", "medium", "low", "info")))
    print()
    if verbose and rep.get("hexdump"):
        section("Hex dump (first bytes)")
        for ln in rep["hexdump"].splitlines():
            print(color("  " + ln, C.DIM))
    section("Findings")
    render_findings(rep["findings"], show_info=verbose)
    _render_accepted(rep)
    meta = rep.get("meta") or {}
    if verbose and meta.get("classes"):
        section("Classes / types observed")
        for c in meta["classes"][:20]:
            name = c if isinstance(c, str) else c.get("name", str(c))
            print(f"  │ {color(plain(name), C.WHITE)}")
    if verbose and meta.get("globals"):
        section("Pickle GLOBAL imports")
        for gbl in meta["globals"][:20]:
            print(f"  │ {plain(gbl.get('module'))}.{plain(gbl.get('attr'))}")
    if verbose and CONFIG.get("show_opcodes") and meta.get("opcodes"):
        section("Pickle opcodes")
        for op in meta["opcodes"]:
            arg = "" if op["arg"] is None else "  " + repr(op["arg"])[:60]
            print(color(f"  {op['pos']:>6}  {op['op']:<20}{arg}", C.DIM))
        if meta["opcode_count"] > len(meta["opcodes"]):
            print(f"  … and {meta['opcode_count'] - len(meta['opcodes'])} more")

def render_scan_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    print_header("Source Sink Scan — " + plain(rep.get("root", "")))
    if rep.get("error"):
        err(rep["error"]); return
    g = rep["grade"]
    print(f"  Files    : {rep['files_scanned']:,}"
          + (("  not looked at=" + str(rep["errors"])) if rep.get("errors") else ""))
    print(f"  Rules    : {rep.get('rules_loaded', len(SINK_RULES))}")
    print(f"  Grade    : {grade_line(g)}")
    print(f"  Findings : "
          + "  ".join(color(s[0].upper() + ":" + str(g["counts"].get(s, 0)), _SEV_COLOR[s])
                      for s in ("critical", "high", "medium", "low", "info")))
    print(f"  Elapsed  : {rep.get('elapsed_ms', 0)} ms")
    for note in rep.get("notes", []):
        warn(plain(note))
    print()
    section("Findings")
    render_findings(rep["findings"], show_info=verbose)
    _render_accepted(rep)
