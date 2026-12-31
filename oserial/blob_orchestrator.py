from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
import base64
import binascii
import hashlib
import re
import sys
import time

from .byte_helpers import hexdump, printable_ratio, safe_text, shannon_entropy
from .config import CONFIG
from .dotnet_parser import analyze_dotnet_bf, analyze_dotnet_soap, analyze_viewstate
from .finding_model import dedupe_findings, finding, sort_findings
from .format_detection import FORMATS, detect_format
from .grading import compute_grade
from .java_parser import analyze_java
from .layer_decoder import unwrap_layers
from .php_parser import analyze_php
from .pickle_parser import analyze_pickle
from .poly_analyzers import analyze_java_xml, analyze_json, analyze_json_poly, analyze_node, analyze_yaml
from .ruby_parser import analyze_ruby
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# Blob orchestrator
# ═══════════════════════════════════════════════════════════════


_ANALYZERS: Dict[str, Callable[[bytes], Tuple[List[Dict[str, Any]], Dict[str, Any]]]] = {
    "java": analyze_java,
    "pickle": analyze_pickle,
    "php": analyze_php,
    "dotnet-bf": analyze_dotnet_bf,
    "dotnet-soap": analyze_dotnet_soap,
    "viewstate": analyze_viewstate,
    "ruby": analyze_ruby,
    "yaml": analyze_yaml,
    "json-poly": analyze_json_poly,
    "json": analyze_json,
    "node": analyze_node,
    "java-xml": analyze_java_xml,
}

def analyze_blob(data: bytes, label: str = "blob",
                 fmt_hint: str = "auto", size: int = 0) -> Dict[str, Any]:
    """Full offline blob inspection. Never deserializes. size: of the whole file, if data is a part."""
    t0 = time.time()
    limit = int(CONFIG.get("max_blob_mb", 16)) * 1024 * 1024
    original_size = max(size, len(data))
    if original_size > limit:
        data = data[:limit]

    inner, layers_in = unwrap_layers(data)
    fmt = fmt_hint if fmt_hint and fmt_hint != "auto" else detect_format(inner)

    findings: List[Dict[str, Any]] = []
    meta: Dict[str, Any] = {"ok": False, "why": "empty" if not inner else "no serialization format known here"}
    analyzer = _ANALYZERS.get(fmt)
    if analyzer and inner:
        try:
            findings, meta = analyzer(inner)
        except Exception as e:  # noqa: BLE001 — a hostile payload must not end the audit
            meta = {"ok": False, "why": "the analysis of " + fmt + " stopped: " + type(e).__name__ + ": " + str(e)[:200]}
    known = bool(meta.get("ok"))
    if not known:
        findings.append(finding(
            "blob", "unknown", "info", "Not recognised, so not judged",
            str(meta.get("why") or "not valid " + FORMATS.get(fmt, fmt)) + ". Entropy=" + format(shannon_entropy(inner), ".2f")
            + " printable=" + format(printable_ratio(inner) * 100, ".0f") + "%",
            evidence=safe_text(inner, 120), fmt=fmt))
    if original_size > limit or any(lay.get("cut") for lay in layers_in):
        findings.append(finding(
            "blob", "cut", "medium", "Only the first part was inspected",
            f"Limit {limit // 1048576} MiB (--max-blob-mb), {original_size} byte(s) given" + ("; a packed layer is cut off or larger" if any(lay.get("cut") for lay in layers_in) else "") + ".",
            fmt=fmt))

    # Layer notes
    for lay in layers_in:
        findings.append(finding(
            "blob", "layer", "info",
            "Decoded layer: " + str(lay.get("layer")),
            "in=" + str(lay.get("in_size")) + " → out=" + str(lay.get("out_size")),
            fmt=fmt,
        ))

    findings = sort_findings(dedupe_findings(findings))
    grade = compute_grade(findings, judged=known)
    return {
        "kind": "blob",
        "label": label,
        "format": fmt,
        "format_name": FORMATS.get(fmt, fmt),
        "original_size": original_size,
        "size": len(inner),
        "truncated_input": original_size > limit,
        "layers": layers_in,
        "entropy": round(shannon_entropy(inner), 3),
        "printable": round(printable_ratio(inner), 3),
        "sha256": hashlib.sha256(inner).hexdigest(),
        "findings": findings,
        "meta": meta,
        "grade": grade,
        "hexdump": hexdump(inner, 96),
        "recognised": known,
        "elapsed_ms": int((time.time() - t0) * 1000),
        "generated": stamp(),
    }

def load_blob_input(path: Optional[str] = None, data_b64: Optional[str] = None,
                    raw: Optional[bytes] = None, hex_str: Optional[str] = None) -> bytes:
    if raw is not None:
        return raw
    if data_b64 is not None:
        s = re.sub(r"\s", "", data_b64).replace("-", "+").replace("_", "/").rstrip("=")
        try:
            return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
        except (binascii.Error, ValueError) as e:
            raise ValueError("invalid --data base64: " + str(e)) from e
    if hex_str is not None:
        compact = re.sub(r"[\s:]", "", hex_str)
        if compact.lower().startswith("0x"):
            compact = compact[2:]
        try:
            return binascii.unhexlify(compact)
        except (binascii.Error, ValueError) as e:
            raise ValueError("invalid --hex: " + str(e)) from e
    if path is not None:
        p = Path(path.strip().strip("'\"")).expanduser()
        if path == "-":
            return sys.stdin.buffer.read(int(CONFIG.get("max_blob_mb", 16)) * 1024 * 1024 + 1)
        if not p.is_file():
            raise FileNotFoundError("blob file not found: " + str(p))
        limit = int(CONFIG.get("max_blob_mb", 16)) * 1024 * 1024
        with open(p, "rb") as f:
            return f.read(limit + 1)
    raise ValueError("no blob input provided")

def blob_size(path: Optional[str]) -> int:
    """0 if it cannot be known, as for a pipe."""
    p = Path((path or "-").strip().strip("'\"")).expanduser()
    return p.stat().st_size if path != "-" and p.is_file() else 0
