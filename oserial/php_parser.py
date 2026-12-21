from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .finding_model import finding
from .knowledge_base import PHP_DANGEROUS_STRINGS, PHP_GADGETS, PHP_MAGIC

# ═══════════════════════════════════════════════════════════════
# PHP serialize() parser
# ═══════════════════════════════════════════════════════════════


class PHPParser:
    def __init__(self, data: bytes) -> None:
        try:
            self.s = data.decode("utf-8", errors="surrogateescape")
        except Exception:  # noqa: BLE001
            self.s = data.decode("latin-1", errors="replace")
        self.i = 0
        self.classes: List[str] = []
        self.strings: List[str] = []
        self.magic_hits: List[str] = []
        self.notes: List[str] = []
        self.truncated = False

    def peek(self, n: int = 1) -> str:
        return self.s[self.i:self.i + n]

    def eat(self, expected: str) -> None:
        if not self.s.startswith(expected, self.i):
            raise ValueError("expected '" + expected + "' at " + str(self.i))
        self.i += len(expected)

    def parse(self) -> Any:
        try:
            return self._value(0)
        except (ValueError, IndexError) as e:
            self.truncated = True
            self.notes.append(str(e)[:160])
            return None

    def _value(self, depth: int) -> Any:
        if depth > 64:
            raise ValueError("max depth")
        if self.i >= len(self.s):
            raise ValueError("eof")
        t = self.s[self.i]
        if t == "N":
            self.eat("N;")
            return None
        if t == "i":
            return self._int()
        if t == "b":
            return self._bool()
        if t == "d":
            return self._float()
        if t == "s":
            return self._string()
        if t == "a":
            return self._array(depth)
        if t in ("O", "C"):
            return self._object(depth, custom=(t == "C"))
        if t == "r" or t == "R":
            return self._ref()
        raise ValueError("unknown type '" + t + "' at " + str(self.i))

    def _int(self) -> int:
        m = re.match(r"i:(-?\d+);", self.s[self.i:])
        if not m:
            raise ValueError("bad int")
        self.i += m.end()
        return int(m.group(1))

    def _bool(self) -> bool:
        m = re.match(r"b:([01]);", self.s[self.i:])
        if not m:
            raise ValueError("bad bool")
        self.i += m.end()
        return m.group(1) == "1"

    def _float(self) -> float:
        m = re.match(r"d:([^;]+);", self.s[self.i:])
        if not m:
            raise ValueError("bad float")
        self.i += m.end()
        try:
            return float(m.group(1))
        except ValueError:
            return 0.0

    def _string(self) -> str:
        m = re.match(r"s:(\d+):\"", self.s[self.i:])
        if not m:
            raise ValueError("bad string header")
        n = int(m.group(1))
        self.i += m.end()
        # Length is in BYTES of the original encoding; approximate with latin-1 roundtrip.
        raw = self.s[self.i:self.i + n]
        self.i += n
        if self.peek(2) == '";':
            self.i += 2
        else:
            # tolerate missing terminator
            if self.peek(1) == '"':
                self.i += 1
            if self.peek(1) == ";":
                self.i += 1
        if len(raw) <= 512:
            self.strings.append(raw)
            for magic in PHP_MAGIC:
                if magic in raw:
                    self.magic_hits.append(magic)
        return raw

    def _array(self, depth: int) -> Dict[Any, Any]:
        m = re.match(r"a:(\d+):\{", self.s[self.i:])
        if not m:
            raise ValueError("bad array")
        n = int(m.group(1))
        self.i += m.end()
        out: Dict[Any, Any] = {}
        for _ in range(min(n, 10000)):
            if self.peek(1) == "}":
                break
            k = self._value(depth + 1)
            v = self._value(depth + 1)
            out[k] = v
        if self.peek(1) == "}":
            self.i += 1
        return out

    def _object(self, depth: int, custom: bool = False) -> Dict[str, Any]:
        m = re.match(r"[OC]:(\d+):\"([^\"]*)\":(\d+):\{", self.s[self.i:])
        if not m:
            # Custom C: may use binary payload length after classname
            m2 = re.match(r"C:(\d+):\"([^\"]*)\":(\d+):\{", self.s[self.i:])
            if not m2:
                raise ValueError("bad object")
            m = m2
            custom = True
        nlen, cname, nprops = int(m.group(1)), m.group(2), int(m.group(3))
        self.i += m.end()
        self.classes.append(cname)
        for magic in PHP_MAGIC:
            if magic.lower() in cname.lower():
                self.magic_hits.append(magic)
        props: Dict[Any, Any] = {}
        if custom:
            # Custom serialization: opaque byte payload of length nprops
            payload = self.s[self.i:self.i + nprops]
            self.i += nprops
            if self.peek(1) == "}":
                self.i += 1
            props["__custom__"] = payload[:200]
            if len(payload) <= 512:
                self.strings.append(payload)
        else:
            for _ in range(min(nprops, 10000)):
                if self.peek(1) == "}":
                    break
                k = self._value(depth + 1)
                v = self._value(depth + 1)
                props[k] = v
                if isinstance(k, str):
                    for magic in PHP_MAGIC:
                        if magic in k:
                            self.magic_hits.append(magic)
            if self.peek(1) == "}":
                self.i += 1
        return {"__class__": cname, "props": props}

    def _ref(self) -> str:
        m = re.match(r"[rR]:(\d+);", self.s[self.i:])
        if not m:
            raise ValueError("bad ref")
        self.i += m.end()
        return "R:" + m.group(1)

def analyze_php(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    p = PHPParser(data)
    root = p.parse()
    meta = {
        "ok": root is not None or bool(p.classes),
        "classes": p.classes, "strings": p.strings[:200],
        "magic": sorted(set(p.magic_hits)), "truncated": p.truncated,
        "notes": p.notes, "root_type": type(root).__name__ if root is not None else None,
    }
    if not meta["ok"] and not p.classes:
        findings.append(finding("blob", "php-bad", "info", "Not valid PHP serialize() data",
                                "; ".join(p.notes) or "parse failed", fmt="php"))
        return findings, meta

    findings.append(finding(
        "blob", "php-stream", "info",
        "PHP serialize() payload detected",
        "Classes: " + (", ".join(p.classes[:8]) or "(none)")
        + (("; magic methods referenced: " + ", ".join(sorted(set(p.magic_hits)))) if p.magic_hits else ""),
        fix="Avoid unserialize() on user input. Use json_decode() or allowed_classes option (PHP ≥7.0).",
        fmt="php", refs=["owasp", "phpggc"], mitre=["T1190", "T1059"],
    ))

    if p.classes:
        findings.append(finding(
            "blob", "php-object", "medium",
            "PHP object(s) present in serialized payload",
            "Object serialization enables POP chains via __wakeup / __destruct / __toString.",
            fix="Pass allowed_classes=false (or an explicit allow-list) to unserialize().",
            evidence=", ".join(p.classes[:10]), fmt="php",
            refs=["phpggc", "owasp"], cwe=["CWE-502", "CWE-915"],
        ))

    for magic in sorted(set(p.magic_hits)):
        findings.append(finding(
            "blob", "php-magic", "high",
            "POP-chain magic method reference: " + magic,
            "String or property name references " + magic + " — classic PHP object-injection trigger.",
            fix="Harden magic methods; never unserialize untrusted input.",
            evidence=magic, fmt="php", refs=["phpggc"],
            cwe=["CWE-502", "CWE-915"], mitre=["T1059"],
        ))

    lower_classes = [c.lower() for c in p.classes]
    matched = set()
    for frag, family, sev in PHP_GADGETS:
        for c, cl in zip(p.classes, lower_classes):
            if frag in cl and c not in matched:
                matched.add(c)
                findings.append(finding(
                    "blob", "php-gadget", sev,
                    "PHP gadget class: " + family,
                    "Class '" + c + "' matches known phpggc chain " + family + ".",
                    fix="Upgrade / remove the vulnerable library; never unserialize untrusted data.",
                    evidence=c, fmt="php", refs=["phpggc", "owasp"],
                    cwe=["CWE-502", "CWE-94"], mitre=["T1190", "T1059"],
                ))

    blob_l = data[:4096].decode("latin-1", errors="replace").lower()
    for ds in PHP_DANGEROUS_STRINGS:
        if ds.lower() in blob_l:
            findings.append(finding(
                "blob", "php-string", "high" if ds in ("system", "exec", "eval", "passthru", "shell_exec") else "medium",
                "Dangerous string in PHP payload: " + ds,
                "Payload contains '" + ds + "'.",
                evidence=ds, fmt="php", refs=["phpggc"],
            ))
    return findings, meta
