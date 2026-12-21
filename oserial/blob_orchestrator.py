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
from .poly_analyzers import analyze_java_xml, analyze_json_poly, analyze_node, analyze_yaml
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
    "node": analyze_node,
    "java-xml": analyze_java_xml,
}

def analyze_blob(data: bytes, label: str = "blob",
                 fmt_hint: str = "auto") -> Dict[str, Any]:
    """Full offline blob inspection. Never deserializes."""
    t0 = time.time()
    limit = int(CONFIG.get("max_blob_mb", 16)) * 1024 * 1024
    original_size = len(data)
    if original_size > limit:
        data = data[:limit]

    layers_in: List[Dict[str, Any]] = []
    try:
        inner, layers_in = unwrap_layers(data)
    except Exception as e:  # noqa: BLE001
        inner, layers_in = data, [{"layer": "error", "detail": str(e)[:120]}]

    if fmt_hint and fmt_hint != "auto":
        fmt = fmt_hint
    else:
        fmt = detect_format(inner)

    findings: List[Dict[str, Any]] = []
    meta: Dict[str, Any] = {}
    analyzer = _ANALYZERS.get(fmt)
    if analyzer:
        try:
            findings, meta = analyzer(inner)
        except Exception as e:  # noqa: BLE001
            findings = [finding("blob", "analyze-error", "info",
                                "Analyzer raised on " + fmt,
                                type(e).__name__ + ": " + str(e)[:200],
                                fmt=fmt)]
            meta = {"ok": False, "error": str(e)[:200]}
    else:
        # Heuristic second pass: try each analyzer lightly if magic missed
        for cand, fn in _ANALYZERS.items():
            if cand in ("yaml", "json-poly", "text"):
                continue
            try:
                if detect_format(inner) == cand:
                    findings, meta = fn(inner)
                    fmt = cand
                    break
            except Exception:  # noqa: BLE001
                continue
        if not findings:
            findings.append(finding(
                "blob", "unknown", "info",
                "No known serialization format detected",
                "Entropy=" + format(shannon_entropy(inner), ".2f")
                + " printable=" + format(printable_ratio(inner) * 100, ".0f") + "%",
                evidence=safe_text(inner, 120), fmt="unknown",
            ))
            meta = {"ok": False}

    # Layer notes
    for lay in layers_in:
        findings.append(finding(
            "blob", "layer", "info",
            "Decoded layer: " + str(lay.get("layer")),
            "in=" + str(lay.get("in_size")) + " → out=" + str(lay.get("out_size")),
            fmt=fmt,
        ))

    findings = sort_findings(dedupe_findings(findings))
    grade = compute_grade(findings)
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
        "elapsed_ms": int((time.time() - t0) * 1000),
        "generated": stamp(),
    }

def load_blob_input(path: Optional[str] = None, data_b64: Optional[str] = None,
                    raw: Optional[bytes] = None, hex_str: Optional[str] = None) -> bytes:
    if raw is not None:
        return raw
    if data_b64 is not None:
        s = data_b64.strip().encode("ascii", errors="ignore")
        pad = s + b"=" * (-len(s) % 4)
        try:
            return base64.b64decode(pad)
        except (binascii.Error, ValueError):
            try:
                return base64.urlsafe_b64decode(pad)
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
            return sys.stdin.buffer.read()
        if not p.is_file():
            raise FileNotFoundError("blob file not found: " + str(p))
        limit = int(CONFIG.get("max_blob_mb", 16)) * 1024 * 1024
        size = p.stat().st_size
        with open(p, "rb") as f:
            return f.read(limit if size > limit else size)
    raise ValueError("no blob input provided")
