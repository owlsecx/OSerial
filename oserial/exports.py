from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import quote
import csv
import html
import io
import json
import re

from .identity_constants import __author__, __version__, __website__
from .finding_model import REFS, _SARIF_LEVEL, plain
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# Exports — TXT / MD / JSON / CSV / SARIF / HTML
# ═══════════════════════════════════════════════════════════════


def _grade_text(rep: Dict[str, Any]) -> str:
    g = rep["grade"]
    return "none, nothing could be judged" if g["score"] is None else g["grade"] + " (" + str(g["score"]) + ")"

def report_to_txt(reports: List[Dict[str, Any]]) -> str:
    lines: List[str] = [
        "OSerial — Insecure Deserialization Auditor v" + __version__,
        "Generated: " + stamp(),
        "Author: " + __author__ + "  |  " + __website__,
        "NOTE: Static analysis only — data was NEVER deserialized.",
        "=" * 70,
    ]
    for rep in reports:
        lines.append("")
        if rep.get("kind") == "blob":
            lines += ["BLOB  " + str(rep.get("label")),
                      "  format : " + rep.get("format_name", "") + " (" + rep.get("format", "") + ")",
                      "  size   : " + str(rep.get("size")),
                      "  sha256 : " + str(rep.get("sha256")),
                      "  grade  : " + _grade_text(rep)]
            if rep.get("layers"):
                lines.append("  layers : " + " -> ".join(l["layer"] for l in rep["layers"]))
        else:
            lines += ["SCAN  " + str(rep.get("root")),
                      "  files  : " + str(rep.get("files_scanned")),
                      "  grade  : " + _grade_text(rep)]
        lines += ["  note   : " + n for n in rep.get("notes", [])]
        lines.append("  findings:")
        for f in rep.get("findings", []):
            loc = f.get("location") or ""
            if f.get("line"):
                loc += ":" + str(f["line"])
            lines.append("  - [" + f["severity"].upper() + "] " + f["rule"] + "  " + f["title"])
            if loc:
                lines.append("      at: " + loc)
            if f.get("detail"):
                lines.append("      " + f["detail"])
            if f.get("evidence"):
                lines.append("      evidence: " + f["evidence"])
            if f.get("fix"):
                lines.append("      fix: " + f["fix"])
            lines.append("      " + ", ".join(f.get("cwe", []) + f.get("mitre", [])))
        for f, e in rep.get("accepted", []):
            lines.append("  - [accepted] " + f["rule"] + "  " + f["title"] + "  " + f["location"] + "  reason: " + e["reason"])
        lines.append("-" * 70)
    return "\n".join(lines) + "\n"

def _md(text: str) -> str:
    """Text of a payload must stay text in the page."""
    return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", str(text))

def report_to_md(reports: List[Dict[str, Any]]) -> str:
    lines: List[str] = [
        "# OSerial Report", "",
        "- **Version**: " + __version__,
        "- **Generated**: " + stamp(),
        "- **Safety**: static analysis only — nothing was deserialized", "",
    ]
    for rep in reports:
        if rep.get("kind") == "blob":
            lines += ["## Blob: `" + str(rep.get("label")) + "`", "",
                      "| Field | Value |", "|---|---|",
                      "| Format | " + rep.get("format_name", "") + " |",
                      "| Size | " + str(rep.get("size")) + " |",
                      "| SHA-256 | `" + str(rep.get("sha256")) + "` |",
                      "| Grade | **" + _grade_text(rep) + "** |", ""]
        else:
            lines += ["## Scan: `" + str(rep.get("root")) + "`", "",
                      "| Field | Value |", "|---|---|",
                      "| Files | " + str(rep.get("files_scanned")) + " |",
                      "| Grade | **" + _grade_text(rep) + "** |", ""]
        lines += ["> " + _md(n) + "\n" for n in rep.get("notes", [])]
        lines += ["### Findings", "",
                  "| Severity | Rule | Title | Location | CWE / ATT&CK |",
                  "|---|---|---|---|---|"]
        for f in rep.get("findings", []):
            loc = (f.get("location") or f.get("format") or "").replace("|", "/")
            if f.get("line"):
                loc += ":" + str(f["line"])
            tags = " ".join(f.get("cwe", []) + f.get("mitre", []))
            lines.append("| " + f["severity"] + " | `" + f["rule"] + "` | "
                         + _md(f["title"]) + " | `" + loc + "` | " + tags + " |")
        lines.append("")
        for f in rep.get("findings", []):
            if f["severity"] in ("critical", "high"):
                lines += ["#### " + _md(f["title"]), "", _md(f.get("detail") or "")]
                if f.get("fix"):
                    lines += ["", "> **Remediation:** " + f["fix"]]
                lines.append("")
    return "\n".join(lines) + "\n"

def report_to_json(reports: List[Dict[str, Any]]) -> str:
    def scrub(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: scrub(v) for k, v in obj.items() if k != "hexdump"}
        if isinstance(obj, (list, tuple)):
            return [scrub(x) for x in obj]
        if isinstance(obj, (str, int, float, bool)) or obj is None:
            return obj
        return str(obj)
    payload = {
        "tool": "OSerial", "version": __version__, "generated": stamp(),
        "ethics": "Static analysis only; data was never deserialized.",
        "reports": scrub(reports),
    }
    return json.dumps(payload, indent=2, default=str, ensure_ascii=False)

def report_to_csv(reports: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["kind", "target", "format", "severity", "rule", "title", "location",
                "line", "cwe", "mitre", "evidence", "fix", "grade"])
    for rep in reports:
        target = rep.get("label") or rep.get("root") or ""
        grade = rep.get("grade", {}).get("grade", "")
        fmt = rep.get("format", "source")
        for f in rep.get("findings", []):
            w.writerow([
                rep.get("kind"), target, f.get("format") or fmt, f["severity"], f["rule"],
                f["title"], f.get("location", ""), f.get("line", ""),
                " ".join(f.get("cwe", [])), " ".join(f.get("mitre", [])),
                f.get("evidence", "")[:200], f.get("fix", "")[:200], grade,
            ])
    return buf.getvalue()

def report_to_sarif(reports: List[Dict[str, Any]]) -> str:
    """SARIF 2.1.0 minimal document for CI ingestion."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results = []
    for rep in reports:
        for f in rep.get("findings", []):
            rid = f["rule"]
            if rid not in rules_map:
                rules_map[rid] = {
                    "id": rid,
                    "name": f["title"],
                    "shortDescription": {"text": f["title"]},
                    "fullDescription": {"text": f.get("detail") or f["title"]},
                    "helpUri": (f.get("refs") or [REFS["owasp"]])[0],
                    "defaultConfiguration": {"level": _SARIF_LEVEL.get(f["severity"], "note")},
                    "properties": {
                        "problem.severity": f["severity"],
                        "tags": f.get("cwe", []) + f.get("mitre", []) + ["deserialization", "CWE-502"],
                    },
                }
            loc_uri = f.get("location") or (rep.get("label") if rep.get("kind") == "blob" else rep.get("root")) or "blob"
            # Prefer relative-looking paths as file:// or just path
            physical: Dict[str, Any] = {"artifactLocation": {"uri": quote(loc_uri.replace("\\", "/"))}}
            if f.get("line"):
                physical["region"] = {"startLine": int(f["line"])}
            results.append({
                "ruleId": rid,
                "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["title"] + ((" — " + f["detail"]) if f.get("detail") else "")},
                "locations": [{"physicalLocation": physical}],
                "properties": {
                    "severity": f["severity"],
                    "evidence": f.get("evidence", ""),
                    "fix": f.get("fix", ""),
                    "cwe": f.get("cwe", []),
                    "mitre": f.get("mitre", []),
                },
            })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "OSerial",
                    "version": __version__,
                    "informationUri": "https://" + __website__,
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
            "properties": {
                "ethics": "Static analysis only; data was never deserialized.",
            },
        }],
    }
    return json.dumps(doc, indent=2)

def report_to_html(reports: List[Dict[str, Any]]) -> str:
    """Self-contained page; everything from the payload is escaped."""
    parts = []
    for rep in reports:
        g = rep["grade"]
        name = str(rep.get("label") or rep.get("root") or "")
        parts.append(f"<h2>{html.escape(plain(name))}</h2>")
        what = [("Format", rep.get("format_name", ""), f"{rep.get('size', 0):,} bytes")] if rep.get("kind") == "blob" else [("Files", rep.get("files_scanned", 0), "scanned")]
        parts.append(html_tiles([("Grade", "none" if g["score"] is None else g["grade"], "nothing could be judged" if g["score"] is None else f"{g['score']} of 100")]
                                + what + [(s.capitalize(), g["counts"].get(s, 0), "") for s in ("critical", "high", "medium", "low")]))
        lines = list(rep.get("notes", []))
        if rep.get("layers"):
            lines.append("Layers: " + " → ".join(lay["layer"] for lay in rep["layers"]))
        if rep.get("sha256"):
            lines.append("SHA-256: " + rep["sha256"])
        parts += [f"<p>{html.escape(plain(x))}</p>" for x in lines]
        rows = []
        for f in rep.get("findings", []):
            where = (f["location"] + (f":{f['line']}" if f["line"] else "")) or f["format"]
            rows.append([(html_chip(f["severity"].upper(), f["severity"]), ""), f["rule"], f["title"], where, f["detail"], f["evidence"], f["fix"], " ".join(f["cwe"] + f["mitre"])])
        parts.append(html_table(["Severity", "Rule", "Finding", "Where", "Detail", "Evidence", "Fix", "CWE / ATT&CK"], rows, True) if rows else "<p>No findings</p>")
        if rep.get("accepted"):
            parts.append("<h2>Accepted, not counted</h2>" + html_table(["Rule", "Finding", "Where", "Reason", "Until"],
                         [[f["rule"], f["title"], f["location"] or f["evidence"], e["reason"], e.get("expires") or "–"] for f, e in rep["accepted"]]))
    return html_page("OSerial", __version__, f"{__author__} · {__website__}", "Deserialization audit",
                     [("Generated", stamp()), ("Reports", len(reports))], html_search("Filter by rule, file or text…") + "".join(parts), "Static analysis only — data was never deserialized.")

_EXPORTERS = {
    "txt":   (report_to_txt,   ".txt"),
    "md":    (report_to_md,    ".md"),
    "markdown": (report_to_md, ".md"),
    "json":  (report_to_json,  ".json"),
    "csv":   (report_to_csv,   ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
    "html":  (report_to_html,  ".html"),
}

def format_for(name: str) -> str:
    """The format a file name asks for, or txt."""
    return next((k for k, (_, ext) in _EXPORTERS.items() if name.lower().endswith(ext) or ext == ".html" and name.lower().endswith(".htm")), "txt")

def format_report(reports: List[Dict[str, Any]], fmt: str) -> str:
    fn = _EXPORTERS.get(fmt, _EXPORTERS["txt"])[0]
    return fn(reports)
