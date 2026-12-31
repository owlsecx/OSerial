from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re
import struct

from .byte_helpers import Reader
from .config import CONFIG
from .finding_model import finding
from .knowledge_base import JAVA_DANGEROUS_STRINGS, JAVA_GADGETS

# ═══════════════════════════════════════════════════════════════
# Java object stream parser
# ═══════════════════════════════════════════════════════════════


# Stream constants
_TC_NULL             = 0x70
_TC_REFERENCE        = 0x71
_TC_CLASSDESC        = 0x72
_TC_OBJECT           = 0x73
_TC_STRING           = 0x74
_TC_ARRAY            = 0x75
_TC_CLASS            = 0x76
_TC_BLOCKDATA        = 0x77
_TC_ENDBLOCKDATA     = 0x78
_TC_RESET            = 0x79
_TC_BLOCKDATALONG    = 0x7A
_TC_EXCEPTION        = 0x7B
_TC_LONGSTRING       = 0x7C
_TC_PROXYCLASSDESC   = 0x7D
_TC_ENUM             = 0x7E

_SC_WRITE_METHOD     = 0x01
_SC_BLOCK_DATA       = 0x08
_SC_SERIALIZABLE     = 0x02
_SC_EXTERNALIZABLE   = 0x04
_SC_ENUM             = 0x10

_PRIM_CODES = {
    ord("B"): "byte", ord("C"): "char", ord("D"): "double",
    ord("F"): "float", ord("I"): "int",  ord("J"): "long",
    ord("S"): "short", ord("Z"): "boolean",
}

class JavaStreamParser:
    """Conservative, depth-limited walk of a Java Object Serialization Stream.
    Collects class names, fields, strings and never executes anything."""

    def __init__(self, data: bytes, max_depth: int = 64) -> None:
        self.r = Reader(data)
        self.max_depth = max_depth
        self.handles: Dict[int, Any] = {}
        self.next_handle = 0x7E0000
        self.classes: List[Dict[str, Any]] = []
        self.strings: List[str] = []
        self.notes: List[str] = []
        self.truncated = False
        self.objects = 0

    def _new_handle(self, obj: Any) -> int:
        h = self.next_handle
        self.handles[h] = obj
        self.next_handle += 1
        return h

    def parse(self) -> Dict[str, Any]:
        try:
            magic = self.r.u16()
            version = self.r.u16()
            if magic != 0xACED:
                return {"ok": False, "error": "not a Java serialization stream (bad magic)"}
            if version != 5:
                self.notes.append("unusual stream version " + str(version))
            while not self.r.eof():
                try:
                    self._content(0)
                    self.objects += 1
                except Reader.Truncated as e:
                    self.truncated = True
                    self.notes.append(str(e))
                    break
                except (ValueError, RecursionError, struct.error, UnicodeError, TypeError, AttributeError) as e:
                    self.notes.append("parse stop: " + type(e).__name__ + ": " + str(e)[:120])
                    self.truncated = True
                    break
        except Reader.Truncated:
            self.truncated = True
        return {
            "ok": True, "truncated": self.truncated, "objects": self.objects,
            "classes": self.classes, "strings": self.strings, "notes": self.notes,
            "class_names": [c["name"] for c in self.classes],
        }

    def _content(self, depth: int) -> Any:
        if depth > self.max_depth:
            raise Reader.Truncated("nested deeper than the setting max_depth allows")
        if self.r.eof():
            raise Reader.Truncated("eof")
        tc = self.r.u8()
        return self._dispatch(tc, depth)

    def _dispatch(self, tc: int, depth: int) -> Any:
        if tc == _TC_NULL:
            return None
        if tc == _TC_REFERENCE:
            return self.handles.get(self.r.u32())
        if tc == _TC_STRING:
            return self._string(False)
        if tc == _TC_LONGSTRING:
            return self._string(True)
        if tc == _TC_CLASSDESC:
            return self._class_desc(depth, proxy=False)
        if tc == _TC_PROXYCLASSDESC:
            return self._class_desc(depth, proxy=True)
        if tc == _TC_OBJECT:
            return self._new_object(depth)
        if tc == _TC_ARRAY:
            return self._array(depth)
        if tc == _TC_CLASS:
            desc = self._content(depth + 1)
            self._new_handle(desc)
            return desc
        if tc == _TC_ENUM:
            return self._enum(depth)
        if tc == _TC_BLOCKDATA:
            n = self.r.u8()
            return self.r.read(n)
        if tc == _TC_BLOCKDATALONG:
            n = self.r.u32()
            return self.r.read(n)
        if tc == _TC_ENDBLOCKDATA:
            return None
        if tc == _TC_RESET:
            self.handles.clear()
            self.next_handle = 0x7E0000
            return None
        if tc == _TC_EXCEPTION:
            self.notes.append("TC_EXCEPTION in stream")
            self._content(depth + 1)
            return None
        raise Reader.Truncated("unknown type code 0x%02x at %d" % (tc, self.r.pos - 1))

    def _string(self, long: bool) -> str:
        n = self.r.i64() if long else self.r.u16()
        if n < 0 or n > self.r.remaining():
            raise Reader.Truncated("bad string length " + str(n))
        raw = self.r.read(n)
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            s = raw.decode("latin-1", errors="replace")
        self._new_handle(s)
        self.strings.append(s[:512])
        return s

    def _class_desc(self, depth: int, proxy: bool) -> Dict[str, Any]:
        if proxy:
            handle = self._new_handle(None)
            n = self.r.u32()
            ifaces = [self._utf() for _ in range(min(n, self.r.remaining()))]
            desc: Dict[str, Any] = {"name": "Proxy", "proxy": True, "interfaces": ifaces,
                                    "fields": [], "flags": 0, "suid": 0}
            self.handles[handle] = desc
            self._class_annotation(depth)
            desc["super"] = self._content(depth + 1)
            self.classes.append(desc)
            return desc
        name = self._utf()
        suid = self.r.i64()
        handle = self._new_handle(None)
        flags = self.r.u8()
        nfields = self.r.u16()
        fields = []
        for _ in range(nfields):
            tcode = self.r.u8()
            fname = self._utf()
            ftype = ""
            if tcode == ord("[" ) or tcode == ord("L"):
                ftype = str(self._content(depth + 1) or "")
            else:
                ftype = _PRIM_CODES.get(tcode, chr(tcode))
            fields.append({"name": fname, "type": ftype, "code": chr(tcode) if 32 <= tcode < 127 else "?"})
        desc = {"name": name, "suid": suid, "flags": flags, "fields": fields, "proxy": False}
        self.handles[handle] = desc
        self._class_annotation(depth)
        desc["super"] = self._content(depth + 1)
        self.classes.append(desc)
        return desc

    def _utf(self) -> str:
        n = self.r.u16()
        raw = self.r.read(n)
        return raw.decode("utf-8", errors="replace")

    def _class_annotation(self, depth: int) -> None:
        while not self.r.eof():
            if self.r.peek(1)[:1] == bytes([_TC_ENDBLOCKDATA]):
                self.r.u8()
                return
            self._content(depth + 1)

    def _class_chain(self, desc: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        chain = []
        while isinstance(desc, dict):
            chain.append(desc)
            desc = desc.get("super")
        return chain

    def _new_object(self, depth: int) -> Dict[str, Any]:
        desc = self._content(depth + 1)
        obj: Dict[str, Any] = {"__class__": (desc or {}).get("name") if isinstance(desc, dict) else None}
        self._new_handle(obj)
        for cd in reversed(self._class_chain(desc if isinstance(desc, dict) else None)):
            flags = cd.get("flags", 0)
            for f in cd.get("fields", []):
                obj[f["name"]] = self._read_field(f, depth)
            if flags & _SC_EXTERNALIZABLE and not flags & _SC_BLOCK_DATA:
                raise Reader.Truncated("old Externalizable data has no end mark")
            if flags & (_SC_WRITE_METHOD | _SC_EXTERNALIZABLE):
                self._object_annotation(depth)
        return obj

    def _read_field(self, field: Dict[str, Any], depth: int) -> Any:
        code = field.get("code", "L")
        sizes = {"B": 1, "C": 2, "D": 8, "F": 4, "I": 4, "J": 8, "S": 2, "Z": 1}
        if code in sizes:
            raw = self.r.read(sizes[code])
            if code == "Z":
                return bool(raw[0])
            if code == "B":
                return raw[0]
            fmt = {2: ">H", 4: ">i", 8: ">q"}.get(sizes[code], ">i")
            if code == "D":
                return struct.unpack(">d", raw)[0]
            if code == "F":
                return struct.unpack(">f", raw)[0]
            if code == "S":
                return struct.unpack(">h", raw)[0]
            if code == "J":
                return struct.unpack(">q", raw)[0]
            return struct.unpack(fmt, raw)[0]
        return self._content(depth + 1)

    def _object_annotation(self, depth: int) -> None:
        while not self.r.eof():
            b = self.r.peek(1)
            if not b:
                return
            if b[0] == _TC_ENDBLOCKDATA:
                self.r.u8()
                return
            self._content(depth + 1)

    def _array(self, depth: int) -> List[Any]:
        desc = self._content(depth + 1)
        size = struct.unpack(">i", self.r.read(4))[0]
        if size < 0:
            raise Reader.Truncated("bad array size " + str(size))
        name = (desc or {}).get("name", "[?") if isinstance(desc, dict) else "[?"
        arr: List[Any] = []
        self._new_handle(arr)
        if name.startswith("[") and len(name) > 1 and name[1] in "BCDFIJSZ":
            width = {"B": 1, "C": 2, "D": 8, "F": 4, "I": 4, "J": 8, "S": 2, "Z": 1}[name[1]]
            arr.append(self.r.read(size * width))
        else:
            for _ in range(size):
                arr.append(self._content(depth + 1))
        return arr

    def _enum(self, depth: int) -> str:
        self._content(depth + 1)
        handle = self._new_handle(None)
        name = self.handles[handle] = str(self._content(depth + 1))
        return name

def _gadget(name: str, family: str, sev: str, detail: str) -> Dict[str, Any]:
    return finding(
        "blob", "java-gadget", sev, "Java gadget class: " + family, detail,
        fix="Block this class with an ObjectInputFilter; remove the vulnerable library from the classpath.",
        evidence=name, fmt="java", refs=["ysoserial", "jep290", "owasp"],
        mitre=["T1190", "T1059"], cwe=["CWE-502", "CWE-94"])

def analyze_java(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    parser = JavaStreamParser(data, max_depth=int(CONFIG.get("max_depth", 64)))
    meta = parser.parse()
    if not meta.get("ok"):
        meta["why"] = meta.get("error", "the stream ends after its first bytes")
        return findings, meta

    findings.append(finding(
        "blob", "java-stream", "info",
        "Java Object Serialization Stream detected (AC ED 00 05)",
        "Parsed " + str(meta["objects"]) + " content(s), " + str(len(meta["classes"])) + " class descriptor(s)"
        + (" — truncated" if meta["truncated"] else ""),
        fix="Prefer JSON / protobuf; enable JEP 290 ObjectInputFilter allow-lists.",
        fmt="java", refs=["owasp", "jep290", "ysoserial"],
        mitre=["T1190", "T1203"],
    ))

    names = set(meta.get("class_names", []))
    matched = set()
    for frag, family, sev in JAVA_GADGETS:
        for orig in names:
            bare = orig.lstrip("[")
            bare = bare[1:-1] if orig.startswith("[") and bare.startswith("L") else bare
            if (bare == frag or bare.startswith(frag + "$")) and orig not in matched:
                matched.add(orig)
                findings.append(_gadget(orig, family, sev, "Class '" + orig + "' is a known ysoserial / gadget-chain component (" + family + ")."))
        # where the walk stopped, the name can still stand in the bytes
        if meta["truncated"] and frag.encode() in data and not any(frag in m for m in matched) and re.search(re.escape(frag.encode()) + rb"(?![\w.])", data):
            matched.add(frag)
            findings.append(_gadget(frag, family, sev, "The name '" + frag + "' (" + family + ") stands in the part that could not be read."))

    for s in dict.fromkeys(meta.get("strings", [])):
        for needle, desc in JAVA_DANGEROUS_STRINGS:
            if re.search(r"(?<!\w)" + re.escape(needle) + (r"(?!\w)" if needle[-1].isalnum() and needle != "Pwner" else ""), s):
                findings.append(finding(
                    "blob", "java-string", "high" if needle in ("ysoserial", "Pwner", "ldap://", "rmi://") else "medium",
                    "Suspicious string in Java stream: " + desc,
                    "Found '" + needle + "' inside a serialized string.",
                    evidence=s[:120], fmt="java",
                    refs=["ysoserial"], mitre=["T1059", "T1105"],
                ))
                break

    if any(c.get("proxy") for c in meta.get("classes", [])):
        findings.append(finding(
            "blob", "java-proxy", "medium",
            "Dynamic proxy class descriptor present",
            "TC_PROXYCLASSDESC appears — AnnotationInvocationHandler / AOP proxies often start gadget chains.",
            fix="Reject Proxy classes via ObjectInputFilter unless explicitly required.",
            fmt="java", refs=["ysoserial"],
        ))

    if meta.get("truncated"):
        findings.append(finding("blob", "java-truncated", "medium", "Stream broken or cut off",
                                "; ".join(meta["notes"]) + ". What follows was not walked through; known names were searched in the bytes.",
                                fmt="java"))
    return findings, meta
