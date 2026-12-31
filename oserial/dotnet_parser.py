from __future__ import annotations

from typing import Any, Dict, List, Tuple
import base64
import binascii
import re

from .byte_helpers import Reader, ascii_strings
from .finding_model import finding
from .knowledge_base import DOTNET_GADGETS

# ═══════════════════════════════════════════════════════════════
# .NET BinaryFormatter / SoapFormatter / ViewState
# ═══════════════════════════════════════════════════════════════


# BinaryFormatter record types (System.Runtime.Serialization.Formatters.Binary)
_BF_REC = {
    0: "SerializedStreamHeader", 1: "ClassWithId", 2: "SystemClassWithMembers",
    3: "ClassWithMembers", 4: "SystemClassWithMembersAndTypes",
    5: "ClassWithMembersAndTypes", 6: "BinaryObjectString", 7: "BinaryArray",
    8: "MemberPrimitiveTyped", 9: "MemberReference", 10: "ObjectNull",
    11: "MessageEnd", 12: "BinaryLibrary", 13: "ObjectNullMultiple256",
    14: "ObjectNullMultiple", 15: "ArraySinglePrimitive", 16: "ArraySingleObject",
    17: "ArraySingleString", 21: "MethodCall", 22: "MethodReturn",
}

def _names_type(text: str, name: str) -> bool:
    """The full type name, not one that only begins like it."""
    return re.search(r"(?<![\w.])" + re.escape(name) + r"(?![\w])", text) is not None

def analyze_dotnet_bf(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    libraries: List[str] = []
    class_names: List[str] = []
    strings: List[str] = []
    records: List[str] = []
    notes: List[str] = []
    r = Reader(data)
    try:
        if r.peek(1) and r.peek(1)[0] == 0:
            r.u8(); r.i32le(); r.i32le(); r.i32le(); r.i32le()
            records.append("SerializedStreamHeader")
        for _ in range(400):
            if r.eof():
                break
            try:
                rt = r.u8()
            except Reader.Truncated:
                break
            name = _BF_REC.get(rt, "Unknown(" + str(rt) + ")")
            records.append(name)
            try:
                if rt == 12:  # BinaryLibrary
                    r.i32le(); libraries.append(_bf_string(r))
                elif rt == 6:  # BinaryObjectString
                    r.i32le(); strings.append(_bf_string(r))
                elif rt in (4, 5, 2, 3):
                    r.i32le(); cname = _bf_string(r); class_names.append(cname)
                    n = max(0, min(r.i32le(), 256))
                    for _m in range(n):
                        _bf_string(r)
                    # best-effort skip of type-info / library id
                    skip = min(n * 4 + 8, r.remaining())
                    r.read(skip)
                elif rt == 1:
                    r.i32le(); r.i32le()
                elif rt == 11:
                    break
                elif rt in (10,):
                    pass
                elif rt in (13,):
                    r.u8()
                elif rt in (14, 9):
                    r.i32le()
                else:
                    notes.append("stop at record type " + str(rt)); break
            except Reader.Truncated:
                notes.append("truncated during " + name); break
    except Exception as e:  # noqa: BLE001
        notes.append(type(e).__name__ + ": " + str(e)[:120])

    # the walk ends at the first record it cannot skip; type names are plain text behind it too
    raw = [m.decode("ascii") for m in re.findall(rb"(?:System|Microsoft)\.[A-Za-z][\w.+`]+", data)]
    class_names = list(dict.fromkeys(class_names + raw))

    if not records:
        return [], {"ok": False, "why": "no BinaryFormatter record"}
    meta = {
        "ok": True,
        "records": records[:100], "classes": class_names[:100],
        "libraries": libraries[:50], "strings": strings[:100], "notes": notes,
    }
    findings.append(finding(
        "blob", "dotnet-bf", "high",
        ".NET BinaryFormatter stream detected",
        "BinaryFormatter is unsafe for untrusted data and is obsolete in .NET 5+.",
        fix="Migrate to DataContractSerializer / System.Text.Json. Never deserialize untrusted BF payloads.",
        fmt="dotnet-bf", refs=["bf", "ysonet", "owasp"],
        cwe=["CWE-502"], mitre=["T1203", "T1059"],
    ))
    for frag, family, sev in DOTNET_GADGETS:
        for cn in class_names + strings + libraries:
            if _names_type(cn, frag):
                findings.append(finding(
                    "blob", "dotnet-gadget", sev,
                    ".NET gadget: " + family,
                    "Type / string '" + cn[:120] + "' matches ysoserial.net gadget " + family + ".",
                    fix="Block this type; disable BinaryFormatter / NetDataContractSerializer.",
                    evidence=cn[:160], fmt="dotnet-bf",
                    refs=["ysonet", "bf"], cwe=["CWE-502", "CWE-94"],
                    mitre=["T1059", "T1203"],
                ))
                break
    return findings, meta

def _bf_string(r: Reader) -> str:
    n = r.varint7()
    if n < 0 or n > 1 << 20:
        raise Reader.Truncated("bad bf string length")
    return r.read(n).decode("utf-8", errors="replace")

def analyze_dotnet_soap(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    text = data.decode("utf-8", errors="replace")
    types = re.findall(r'xsi:type="(?:a\d+:)?([^"]+)"', text)
    types += re.findall(r'clr/nsassem/([^/"\s]+)', text)
    types = list(dict.fromkeys(types))
    meta = {"ok": True, "types": types[:100]}
    findings.append(finding(
        "blob", "dotnet-soap", "high",
        ".NET SoapFormatter / SOAP-CLR envelope detected",
        "SoapFormatter shares BinaryFormatter's type-resolution attack surface.",
        fix="Do not deserialize untrusted SOAP-CLR. Prefer XmlSerializer with known types.",
        fmt="dotnet-soap", refs=["bf", "ysonet"],
    ))
    for frag, family, sev in DOTNET_GADGETS:
        for t in types:
            if t == frag.split(".")[-1] or _names_type(t, frag):
                findings.append(finding(
                    "blob", "dotnet-gadget", sev, ".NET SOAP gadget: " + family,
                    "Type '" + t + "' matches " + family + ".",
                    evidence=t, fmt="dotnet-soap", refs=["ysonet"],
                ))
                break
    return findings, meta

def analyze_viewstate(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    raw = data
    # Often base64 already peeled; also accept textual /wEPDw...
    if raw[:1] != b"\xff" and b"/wE" in raw[:8]:
        try:
            pad = raw.strip() + b"=" * (-len(raw.strip()) % 4)
            raw = base64.b64decode(pad)
        except (binascii.Error, ValueError):
            pass

    meta: Dict[str, Any] = {"ok": False, "decoded_size": len(raw)}
    if raw[:2] != b"\xff\x01":
        # Still treat as possible LosFormatter if ASCII strings look like .NET types
        strings = ascii_strings(raw)
        if not any("System." in s for s in strings):
            meta["why"] = "no ViewState frame (FF 01 is missing)"
            return findings, meta

    meta["ok"] = True
    strings = ascii_strings(raw, minimum=6)
    meta["strings"] = strings[:100]

    findings.append(finding(
        "blob", "viewstate", "medium",
        "ASP.NET ViewState / LosFormatter payload detected",
        "LosFormatter / ObjectStateFormatter can embed BinaryFormatter gadgets when ViewStateEncryptionMode is Off / MAC is weak.",
        fix="Ensure EnableViewStateMac=true (mandatory since ASP.NET 4.5.2) and set a strong machineKey. Prefer DisableViewState when unused.",
        fmt="viewstate", refs=["viewstate", "ysonet", "owasp"],
        cwe=["CWE-502", "CWE-345"], mitre=["T1190"],
    ))

    # Heuristic MAC-less / unsigned ViewState: very short trailer or known ysoserial types
    # Real MACs are 20 (HMACSHA1) or 32 (HMACSHA256) bytes at the end; absence is hard to
    # prove, so we raise when known gadget type strings are present (implies attacker-controlled).
    matched = False
    for frag, family, sev in DOTNET_GADGETS:
        for s in strings:
            if _names_type(s, frag):
                matched = True
                findings.append(finding(
                    "blob", "viewstate-gadget", "critical",
                    "ViewState contains .NET gadget: " + family,
                    "Embedded type '" + s[:120] + "' — likely signed with a leaked/forged machineKey or MAC-less.",
                    fix="Rotate machineKey; keep EnableViewStateMac=true; set ViewStateEncryptionMode=Always.",
                    evidence=s[:160], fmt="viewstate",
                    refs=["viewstate", "ysonet"], cwe=["CWE-502", "CWE-345"],
                    mitre=["T1190", "T1059"],
                ))
                break
    if not matched and len(raw) > 32:
        # Tip about verifying MAC
        findings.append(finding(
            "blob", "viewstate-mac-hint", "info",
            "Verify ViewState MAC configuration on the server",
            "Static inspection cannot prove MAC validity. Confirm EnableViewStateMac=true and a unique machineKey.",
            fix="EnableViewStateMac=true; ViewStateEncryptionMode=Always; machineKey validation=HMACSHA256.",
            fmt="viewstate", refs=["viewstate"],
        ))
    return findings, meta
