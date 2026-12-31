from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .byte_helpers import Reader
from .finding_model import finding
from .knowledge_base import RUBY_GADGETS

# ═══════════════════════════════════════════════════════════════
# Ruby Marshal
# ═══════════════════════════════════════════════════════════════


_RUBY_TRUE = 84; _RUBY_FALSE = 70; _RUBY_NIL = 48
_RUBY_FIXNUM = 105; _RUBY_BIGNUM = 108
_RUBY_STRING = 34; _RUBY_SYMBOL = 58; _RUBY_SYMLINK = 59
_RUBY_ARRAY = 91; _RUBY_HASH = 123; _RUBY_HASHDEF = 125
_RUBY_OBJECT = 111; _RUBY_USERDEF = 117; _RUBY_USRMARSHAL = 85
_RUBY_CLASS = 99; _RUBY_MODULE = 109; _RUBY_OBJECTLINK = 64
_RUBY_IVAR = 73; _RUBY_EXTENDED = 101; _RUBY_DATA = 100
_RUBY_STRUCT = 83; _RUBY_REGEXP = 47; _RUBY_FLOAT = 102

class RubyMarshalParser:
    """Depth-limited Marshal 4.8 walker — collects class/symbol names only."""

    def __init__(self, data: bytes) -> None:
        self.r = Reader(data)
        self.symbols: List[str] = []
        self.objects: List[Any] = []
        self.classes: List[str] = []
        self.strings: List[str] = []
        self.notes: List[str] = []
        self.truncated = False

    def parse(self) -> Any:
        try:
            major = self.r.u8(); minor = self.r.u8()
            if major != 4 or minor != 8:
                self.notes.append("unusual Marshal version " + str(major) + "." + str(minor))
            root = self._value(0)
            if self.r.remaining():
                self.notes.append(f"{self.r.remaining()} byte(s) after the end")
            return root
        except Reader.Truncated as e:
            self.truncated = True
            self.notes.append(str(e))
            return None
        except Exception as e:  # noqa: BLE001
            self.notes.append(type(e).__name__ + ": " + str(e)[:120])
            return None

    def _fixnum(self) -> int:
        b = self.r.u8()
        if b == 0:
            return 0
        if 1 <= b <= 4:
            n = 0
            for i in range(b):
                n |= self.r.u8() << (8 * i)
            return n
        if b >= 0xFC:
            nbytes = 0x100 - b
            raw = self.r.read(nbytes)
            n = 0
            for i, by in enumerate(raw):
                n |= by << (8 * i)
            sign = 1 << (8 * nbytes - 1)
            return n - (1 << (8 * nbytes)) if n >= sign else n
        if b <= 0xFA:
            return b - 5
        return b - 0x100 + 5

    def _bytes(self) -> bytes:
        n = self._fixnum()
        if n < 0 or n > 1 << 20:
            raise Reader.Truncated("bad length " + str(n))
        return self.r.read(n)

    def _count(self) -> int:
        n = self._fixnum()
        if n < 0 or n > self.r.remaining():
            raise Reader.Truncated("bad count " + str(n))
        return n

    def _value(self, depth: int) -> Any:
        if depth > 64:
            raise Reader.Truncated("nested deeper than 64 levels")
        t = self.r.u8()
        if t in (_RUBY_NIL, _RUBY_TRUE, _RUBY_FALSE):
            return { _RUBY_NIL: None, _RUBY_TRUE: True, _RUBY_FALSE: False }[t]
        if t == _RUBY_FIXNUM:
            return self._fixnum()
        if t == _RUBY_FLOAT:
            s = self._bytes().decode("ascii", "replace"); self.objects.append(s); return s
        if t == _RUBY_STRING:
            s = self._bytes().decode("utf-8", errors="replace")
            self.objects.append(s); self.strings.append(s); return s
        if t == _RUBY_SYMBOL:
            s = self._bytes().decode("utf-8", errors="replace")
            self.symbols.append(s); return s
        if t == _RUBY_SYMLINK:
            idx = self._fixnum()
            return self.symbols[idx] if 0 <= idx < len(self.symbols) else "?"
        if t == _RUBY_OBJECTLINK:
            idx = self._fixnum()
            return self.objects[idx] if 0 <= idx < len(self.objects) else "?"
        if t == _RUBY_ARRAY:
            n = self._count()
            arr = [self._value(depth + 1) for _ in range(n)]
            self.objects.append(arr); return arr
        if t in (_RUBY_HASH, _RUBY_HASHDEF):
            n = self._count()
            h = {}
            for _ in range(n):
                k = self._value(depth + 1); v = self._value(depth + 1)
                h[repr(k)[:80]] = v
            if t == _RUBY_HASHDEF:
                h["__default__"] = self._value(depth + 1)
            self.objects.append(h); return h
        if t == _RUBY_OBJECT:
            cname = self._value(depth + 1); self.classes.append(str(cname))
            n = self._count()
            obj = {"__class__": str(cname)}
            for _ in range(n):
                k = self._value(depth + 1); v = self._value(depth + 1)
                obj[str(k)] = v
            self.objects.append(obj); return obj
        if t in (_RUBY_USERDEF, _RUBY_USRMARSHAL, _RUBY_DATA):
            cname = self._value(depth + 1); self.classes.append(str(cname))
            payload = self._value(depth + 1) if t == _RUBY_USRMARSHAL else self._bytes()
            obj = {"__class__": str(cname), "__userdef__": True}
            self.objects.append(obj); return obj
        if t == _RUBY_IVAR:
            inner = self._value(depth + 1)
            n = self._count()
            for _ in range(n):
                self._value(depth + 1); self._value(depth + 1)
            return inner
        if t == _RUBY_STRUCT:
            cname = self._value(depth + 1); self.classes.append(str(cname))
            n = self._count()
            for _ in range(n):
                self._value(depth + 1); self._value(depth + 1)
            self.objects.append(cname); return cname
        if t in (_RUBY_CLASS, _RUBY_MODULE):
            name = self._bytes().decode("utf-8", "replace")
            self.classes.append(name); self.objects.append(name); return name
        if t == _RUBY_REGEXP:
            s = self._bytes().decode("utf-8", "replace"); self.r.u8()
            self.objects.append(s); return s
        if t == _RUBY_BIGNUM:
            self.r.u8(); nwords = self._fixnum()
            self.r.read(max(0, nwords) * 2); return 0
        if t == _RUBY_EXTENDED:
            self._value(depth + 1); return self._value(depth + 1)
        if t == 67:                       # a String, Array … of an own class
            cname = self._value(depth + 1); self.classes.append(str(cname))
            return self._value(depth + 1)
        raise Reader.Truncated("unknown type 0x%02x at %d" % (t, self.r.pos - 1))

def analyze_ruby(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    p = RubyMarshalParser(data)
    root = p.parse()
    meta = {
        "ok": data[:2] == b"\x04\x08" or bool(p.classes),
        "classes": p.classes, "symbols": p.symbols[:100],
        "strings": p.strings[:100], "notes": p.notes, "truncated": p.truncated,
        "root_type": type(root).__name__,
    }
    findings.append(finding(
        "blob", "ruby-marshal", "medium" if p.classes else "info",
        "Ruby Marshal stream detected (04 08)",
        "Marshal.load on untrusted data is RCE. Classes: " + (", ".join(p.classes[:8]) or "(none)"),
        fix="Never Marshal.load untrusted data. Prefer JSON. Use a safe white-list of permitted classes if unavoidable.",
        fmt="ruby", refs=["ruby", "rubygad", "owasp"],
        cwe=["CWE-502"], mitre=["T1190", "T1059"],
    ))
    if p.truncated:
        findings.append(finding("blob", "ruby-broken", "medium", "Ruby Marshal stream is broken or cut off",
                                "; ".join(p.notes) + ". What follows was not looked at.", fmt="ruby"))
    for frag, family, sev in RUBY_GADGETS:
        # the class itself or one inside it; a text that only contains the word is none
        for c in dict.fromkeys(p.classes + [s for s in p.symbols if s[:1].isupper()]):
            if c == frag or c.startswith(frag + "::"):
                findings.append(finding(
                    "blob", "ruby-gadget", sev,
                    "Ruby Marshal gadget: " + family,
                    "Found '" + str(c)[:120] + "' — known gadget component (" + family + ").",
                    fix="Upgrade RubyGems / Rails; do not Marshal.load untrusted input.",
                    evidence=str(c)[:160], fmt="ruby",
                    refs=["rubygad", "ruby"], cwe=["CWE-502", "CWE-94"],
                    mitre=["T1059"],
                ))
                break
    return findings, meta
