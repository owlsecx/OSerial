from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .byte_helpers import safe_text
from .finding_model import finding
from .format_detection import unescape_json
from .knowledge_base import JAVA_GADGETS, JSON_POLY_DANGEROUS, JSON_POLY_RULES, YAML_TAG_RULES

# ═══════════════════════════════════════════════════════════════
# YAML / JSON-poly / node-serialize / Java-XML analyzers
# ═══════════════════════════════════════════════════════════════


def analyze_yaml(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    text = data.decode("utf-8", errors="replace")
    # the long spelling of the same tag, and tags renamed by the document
    text = re.sub(r"!<tag:yaml\.org,2002:([^>\s]+)>", r"!!\1", text)
    text = re.sub(r"!<!?(ruby/[^>\s]+)>|!<tag:ruby\.yaml\.org,2002:([^>\s]+)>", lambda m: "!" + (m.group(1) or "ruby/" + m.group(2)), text)
    for handle, prefix in re.findall(r"(?m)^%TAG\s+(!\S*)\s+tag:yaml\.org,2002:(\S*)", text):
        text = re.sub(re.escape(handle) + r"(?=\w)", lambda m: "!!" + prefix, text)
    hits: List[Dict[str, str]] = []
    for rx, lang, sev, desc in YAML_TAG_RULES:
        for m in re.finditer(rx, text):
            hits.append({"match": m.group(0), "lang": lang, "severity": sev, "desc": desc})
    meta = {"ok": bool(hits) or text.lstrip()[:1] in ("-", "{", "[", "%", "|", ">"),
            "hits": hits[:50], "size": len(data)}

    if hits:
        findings.append(finding(
            "blob", "yaml-unsafe", "high",
            "YAML document contains unsafe type tags",
            str(len(hits)) + " unsafe tag(s) found — PyYAML/Psych/SnakeYAML unsafe load would instantiate objects.",
            fix="Use yaml.safe_load (PyYAML), YAML.load(..., safe: true) (Psych), SafeConstructor (SnakeYAML).",
            fmt="yaml", refs=["pyyaml", "snakeyaml", "owasp"],
            cwe=["CWE-502"], mitre=["T1059", "T1203"],
        ))
    else:
        findings.append(finding(
            "blob", "yaml-plain", "info",
            "YAML-looking document without known unsafe tags",
            "No !!python / !ruby / !!java tags detected. Still prefer safe_load.",
            fmt="yaml", refs=["pyyaml"],
        ))

    for h in hits:
        findings.append(finding(
            "blob", "yaml-tag", h["severity"],
            "Unsafe YAML tag (" + h["lang"] + "): " + h["desc"],
            "Matched tag " + h["match"],
            fix="Remove the tag; load with a safe schema / SafeConstructor.",
            evidence=h["match"][:160], fmt="yaml",
            refs=["pyyaml", "snakeyaml", "rubygad"],
            cwe=["CWE-502", "CWE-94"], mitre=["T1059"],
        ))
    if hits and re.search(r"\bos\.system\b|\bsubprocess\b|\bPopen\b|\beval\b|ProcessBuilder", text):
        findings.append(finding(
            "blob", "yaml-payload", "critical",
            "YAML appears to embed an OS-command payload",
            "Document references os.system / subprocess / eval next to unsafe tags.",
            evidence=safe_text(data, 160), fmt="yaml",
            refs=["pyyaml"], cwe=["CWE-502", "CWE-78"],
        ))
    return findings, meta

def analyze_json(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    return [finding("blob", "json-plain", "info", "JSON without type hints",
                    "No @type, @class, $type or py/ field: a parser builds only plain values.", fmt="json")], {"ok": True}

def _is_class(h: Dict[str, str]) -> bool:
    t = h.get("type") or ""
    return h["lang"] in ("python", "node") or "://" not in t and re.search(r"\w\.\w", t) is not None

def analyze_json_poly(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    text = unescape_json(data).decode("utf-8", errors="replace")
    hits = []
    for rx, lang, sev, desc in JSON_POLY_RULES:
        for m in re.finditer(rx, text):
            hits.append({"match": m.group(0)[:200], "type": m.group(1) if m.lastindex else "",
                         "lang": lang, "severity": sev, "desc": desc})
    meta = {"ok": True, "hits": hits[:50]}
    findings.append(finding(
        "blob", "json-poly", "medium" if any(_is_class(h) for h in hits) else "info",
        "JSON with polymorphic type hints detected",
        str(len(hits)) + " type-hint field(s) — Fastjson / Jackson / Json.NET / jsonpickle may auto-instantiate.",
        fix="Disable polymorphic typing (Jackson: ObjectMapper.deactivateDefaultTyping; Json.NET: TypeNameHandling.None; jsonpickle: unpickler safe mode).",
        fmt="json-poly", refs=["jackson", "owasp"],
        cwe=["CWE-502"], mitre=["T1190"],
    ))
    for h in hits:
        # "@type": "Person" is how JSON-LD names a thing, no class of a program
        sev = h["severity"] if _is_class(h) else "info"
        t = h.get("type") or ""
        if any(re.search(r"(?<![A-Za-z])" + re.escape(d) + r"(?![A-Za-z])", t + h["match"]) for d in JSON_POLY_DANGEROUS):
            sev = "critical"
        findings.append(finding(
            "blob", "json-type", sev,
            "Polymorphic type (" + h["lang"] + "): " + h["desc"],
            "Hint: " + (t or h["match"][:80]),
            evidence=h["match"][:160], fmt="json-poly",
            refs=["jackson", "ysonet"], cwe=["CWE-502", "CWE-470"],
        ))
    return findings, meta

def analyze_node(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    text = unescape_json(data).decode("utf-8", errors="replace")
    meta = {"ok": "_$$ND_FUNC$$_" in text}
    findings.append(finding(
        "blob", "node-serialize", "critical",
        "node-serialize IIFE payload detected",
        "The _$$ND_FUNC$$_ marker indicates a serialized JavaScript function that unserialize() will eval.",
        fix="Do not use the 'node-serialize' package on untrusted input. Prefer JSON.parse.",
        evidence=safe_text(data, 160), fmt="node",
        refs=["nodeser", "owasp"], cwe=["CWE-502", "CWE-94"],
        mitre=["T1059.007", "T1203"],
    ))
    if re.search(r"child_process|require\s*\(\s*['\"]child_process|execSync|spawnSync|eval\s*\(", text):
        findings.append(finding(
            "blob", "node-rce", "critical",
            "node-serialize payload references child_process / eval",
            "Classic RCE pattern inside an IIFE.",
            evidence=safe_text(data, 160), fmt="node",
            refs=["nodeser"], cwe=["CWE-502", "CWE-78"],
        ))
    return findings, meta

def analyze_java_xml(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    text = data.decode("utf-8", errors="replace")
    is_xmldec = "java.beans.XMLDecoder" in text or re.search(r"<java\s+version=", text) is not None
    is_xstream = bool(re.search(r"<(?:sorted-set|dynamic-proxy|map|list)\b", text)) and "class=" in text
    meta = {"ok": is_xmldec or is_xstream, "xmldecoder": is_xmldec, "xstream": is_xstream}
    if is_xmldec:
        findings.append(finding(
            "blob", "xmldecoder", "critical", "Java XMLDecoder document detected",
            "XMLDecoder.readObject() executes arbitrary method calls from the XML.",
            fix="Never feed untrusted XML to XMLDecoder. Prefer JAXB / Jackson with known types.",
            fmt="java-xml", refs=["owasp"], cwe=["CWE-502", "CWE-94"], mitre=["T1059", "T1203"],
        ))
    if is_xstream:
        findings.append(finding(
            "blob", "xstream", "high", "Likely XStream XML payload",
            "XStream can instantiate arbitrary classes unless a white-list security framework is configured.",
            fix="xstream.addPermission(NoTypePermission.NONE) then allow only required types.",
            fmt="java-xml", refs=["xstream", "owasp"], cwe=["CWE-502"],
        ))
    for frag, family, sev in JAVA_GADGETS[:20]:
        short = frag.split(".")[-1]
        if re.search(r"\b" + short + r"\b", text):
            findings.append(finding(
                "blob", "java-xml-gadget", sev, "Java XML gadget reference: " + family,
                "Document mentions '" + short + "'.", evidence=short, fmt="java-xml",
                refs=["ysoserial", "xstream"],
            ))
    return findings, meta
