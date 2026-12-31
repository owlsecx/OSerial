from __future__ import annotations

from typing import Dict, Optional
import json
import pickletools
import re

from .byte_helpers import printable_ratio

# ═══════════════════════════════════════════════════════════════
# Format detection
# ═══════════════════════════════════════════════════════════════


FORMATS: Dict[str, str] = {
    "java":      "Java Object Serialization Stream",
    "pickle":    "Python pickle",
    "php":       "PHP serialize()",
    "dotnet-bf": ".NET BinaryFormatter",
    "dotnet-soap": ".NET SoapFormatter",
    "viewstate": "ASP.NET ViewState / LosFormatter",
    "ruby":      "Ruby Marshal",
    "yaml":      "YAML (unsafe tags)",
    "node":      "node-serialize JSON",
    "json-poly": "JSON with polymorphic type hints",
    "json":      "JSON without type hints",
    "java-xml":  "Java XMLDecoder / XStream XML",
    "text":      "Plain text",
    "unknown":   "Unknown / binary",
}

_PHP_START_RE = re.compile(rb"^\s*(?:[OC]:\+?\d+:\"|E:\d+:\"|a:\d+:\{|s:\d+:\"|i:-?\d+;|b:[01];|d:[-0-9.E+]+;|N;)")
_YAML_TAG_RE  = re.compile(rb"!!python/|!ruby/|!!javax\.|!!java\.|!!com\.|!!org\.|!!js/|!<tag:yaml|(?m:^%TAG)")

def _looks_pickle(data: bytes) -> bool:
    if len(data) < 2:
        return False
    if data[0] == 0x80 and data[1] <= 5:
        return True
    # protocol 0 and 1 have no mark at the start: the whole stream must make sense
    if data[:1] not in (b"c", b"(", b"]", b"}", b"S", b"V", b"I", b"L", b"F", b"N", b"i", b"J", b"K", b"M", b"G", b"U", b"X", b")", b"l", b"d", b"t") or b"." not in data:
        return False
    try:
        for op, arg, _pos in pickletools.genops(data):
            if op.name == "GLOBAL" and not re.fullmatch(r"[\w.]+ [\w.<>]+", str(arg)):
                return False
    except Exception:  # noqa: BLE001 — pickletools raises whatever a broken stream causes
        return False
    return len(data) > 3

_ESCAPED = re.compile(rb"\\(?:u00|x)([0-9a-fA-F]{2})")

def unescape_json(data: bytes) -> bytes:
    """"\\u0040type" is read as "@type" by every JSON parser."""
    return _ESCAPED.sub(lambda m: bytes([int(m.group(1), 16)]) if int(m.group(1), 16) > 31 and m.group(1) not in (b"22", b"5c", b"5C") else m.group(0), data)

def _is_json(data: bytes) -> bool:
    try:
        return isinstance(json.loads(data), (dict, list))
    except (ValueError, RecursionError):
        return False

def stripped_json(head: bytes) -> Optional[bytes]:
    """The text if it can only be JSON."""
    s = head.lstrip()
    return s if s[:1] == b"{" and re.match(rb'\{\s*"[^"]*"\s*:', s) and b"!!" not in s and b"!<" not in s and b"!ruby" not in s else None

def detect_format(data: bytes, shallow: bool = False) -> str:
    if not data:
        return "unknown"
    if data[:4] == b"\xac\xed\x00\x05":
        return "java"
    if data[:2] == b"\x04\x08":
        return "ruby"
    if data[:17] == b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00":
        return "dotnet-bf"
    if data[:1] == b"\x00" and data[5:9] == b"\xff\xff\xff\xff":
        return "dotnet-bf"
    if data[:2] == b"\xff\x01":
        return "viewstate"
    if _looks_pickle(data):
        return "pickle"
    head = data[:4096]
    if _PHP_START_RE.match(head) and (len(data.strip()) > 4 or data.strip() == b"N;"):
        return "php"
    if b"_$$ND_FUNC$$_" in unescape_json(data):
        return "node"
    if b"SOAP-ENV:Envelope" in head and b"schemas.microsoft.com/clr/" in data:
        return "dotnet-soap"
    if (b"<java" in head and b"java.beans.XMLDecoder" in head) or re.search(rb"<java\s+version=", head):
        return "java-xml"
    if re.search(rb"<(?:sorted-set|dynamic-proxy|java\.util\.PriorityQueue|map)\b", head) and b"class=" in head:
        return "java-xml"
    if stripped_json(head) is None and _YAML_TAG_RE.search(data):
        return "yaml"
    if head.lstrip()[:1] in (b"{", b"["):
        if re.search(rb'"(?:@type|@class|\$type|py/\w+|__class__)"\s*:', unescape_json(data)):
            return "json-poly"
        if _is_json(data):
            return "json"
    if shallow:
        return "text" if printable_ratio(head) > 0.95 else "unknown"
    if data[:8] == b"/wEPDwUK" or data[:4] == b"/wE":
        return "viewstate"
    return "text" if printable_ratio(head) > 0.95 else "unknown"
