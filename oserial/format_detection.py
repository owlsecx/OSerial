from __future__ import annotations

from typing import Dict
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
    "java-xml":  "Java XMLDecoder / XStream XML",
    "text":      "Plain text",
    "unknown":   "Unknown / binary",
}

_PHP_START_RE = re.compile(rb"^\s*(?:[OC]:\d+:\"|a:\d+:\{|s:\d+:\"|i:-?\d+;|b:[01];|d:[-0-9.E+]+;|N;)")
_YAML_TAG_RE  = re.compile(rb"!!python/|!ruby/|!!javax\.|!!java\.|!!com\.|!!org\.|!!js/|!<tag:yaml")

def _looks_pickle(data: bytes) -> bool:
    if len(data) < 2:
        return False
    if data[0] == 0x80 and 0 <= data[1] <= 5:
        return True
    head = data[:1]
    tail = data.rstrip()[-1:]
    if tail == b"." and head in (b"c", b"(", b"]", b"}", b"S", b"V", b"I", b"L", b"F", b"N", b"i"):
        if head == b"c" and b"\n" in data[:200]:
            return True
        if head in (b"(", b"]", b"}") and re.search(rb"[ctRbsp]", data[:400]):
            return True
        if head in (b"S", b"V") and b"\n" in data[:200]:
            return True
    return False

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
    if _PHP_START_RE.match(head):
        return "php"
    if b"_$$ND_FUNC$$_" in head:
        return "node"
    if b"SOAP-ENV:Envelope" in head and (b"a1:" in head or b"clr/nsassem" in head or b"http://schemas.microsoft.com/clr/" in head):
        return "dotnet-soap"
    if (b"<java" in head and b"class=\"java.beans.XMLDecoder\"" in head) or re.search(rb"<java\s+version=", head):
        return "java-xml"
    if re.search(rb"<(?:sorted-set|dynamic-proxy|java\.util\.PriorityQueue|map)\b", head) and b"class=" in head:
        return "java-xml"
    if _YAML_TAG_RE.search(head):
        return "yaml"
    stripped = head.lstrip()
    if stripped[:1] in (b"{", b"[") and re.search(rb'"(?:@type|@class|\$type|py/object|py/reduce|py/function|__class__)"', head):
        return "json-poly"
    if shallow:
        return "text" if printable_ratio(head) > 0.95 else "unknown"
    if data[:8] == b"/wEPDwUK" or data[:4] == b"/wE":
        return "viewstate"
    return "text" if printable_ratio(head) > 0.95 else "unknown"
