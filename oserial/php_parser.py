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
        self.s = data.decode("latin-1")        # lengths count bytes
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
            root = self._value(0)
            if self.s[self.i:].strip():
                self.notes.append(f"{len(self.s) - self.i} byte(s) after the end")
            return root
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
        if t == "E":
            return self._enum()
        if t in ("O", "C"):
            return self._object(depth, custom=(t == "C"))
        if t == "r" or t == "R":
            return self._ref()
        raise ValueError("unknown type '" + t + "' at " + str(self.i))

    def _int(self) -> int:
        m = re.compile(r"i:([-+]?\d+);").match(self.s, self.i)
        if not m:
            raise ValueError("bad int")
        self.i = m.end()
        return int(m.group(1))

    def _bool(self) -> bool:
        m = re.compile(r"b:([01]);").match(self.s, self.i)
        if not m:
            raise ValueError("bad bool")
        self.i = m.end()
        return m.group(1) == "1"

    def _float(self) -> float:
        m = re.compile(r"d:([^;]+);").match(self.s, self.i)
        if not m:
            raise ValueError("bad float")
        self.i = m.end()
        try:
            return float(m.group(1))
        except ValueError:
            return 0.0

    def _string(self) -> str:
        m = re.compile(r"s:(\d+):\"").match(self.s, self.i)
        if not m:
            raise ValueError("bad string header")
        n = int(m.group(1))
        self.i = m.end()
        raw = self.s[self.i:self.i + n]
        if self.s[self.i + n:self.i + n + 2] != '";':
            raise ValueError("length of a string is wrong at " + str(self.i))
        self.i += n + 2
        text = raw.encode("latin-1").decode("utf-8", "replace")
        self.strings.append(text[:512])
        for magic in PHP_MAGIC:
            if text == magic:
                self.magic_hits.append(magic)
        return text

    def _enum(self) -> str:
        m = re.compile(r'E:\d+:"([^"]*)";').match(self.s, self.i)
        if not m:
            raise ValueError("bad enum")
        self.i = m.end()
        return m.group(1)

    def _array(self, depth: int) -> Dict[Any, Any]:
        m = re.compile(r"a:(\d+):\{").match(self.s, self.i)
        if not m:
            raise ValueError("bad array")
        n = int(m.group(1))
        self.i = m.end()
        out: Dict[Any, Any] = {}
        for _ in range(n):
            k = self._value(depth + 1)
            if not isinstance(k, (int, str)):
                raise ValueError("key of an array is neither number nor text")
            out[k] = self._value(depth + 1)
        self.eat("}")
        return out

    def _object(self, depth: int, custom: bool = False) -> Dict[str, Any]:
        m = re.compile(r"[OC]:\+?(\d+):\"([^\"]*)\":(\d+):\{").match(self.s, self.i)
        if not m:
            raise ValueError("bad object")
        cname, nprops = m.group(2), int(m.group(3))
        self.i = m.end()
        self.classes.append(cname)
        for magic in PHP_MAGIC:
            if magic.lower() in cname.lower():
                self.magic_hits.append(magic)
        props: Dict[Any, Any] = {}
        if custom:
            # Custom serialization: opaque byte payload of length nprops
            payload = self.s[self.i:self.i + nprops]
            self.i += nprops
            self.eat("}")
            self.strings.append(payload[:512])
        else:
            for _ in range(nprops):
                k = self._value(depth + 1)
                if not isinstance(k, (int, str)):
                    raise ValueError("name of a property is neither number nor text")
                props[k] = self._value(depth + 1)
            self.eat("}")
        return {"__class__": cname, "props": props}

    def _ref(self) -> str:
        m = re.compile(r"[rR]:(\d+);").match(self.s, self.i)
        if not m:
            raise ValueError("bad ref")
        self.i = m.end()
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
    if not p.classes and not p.strings and p.truncated:
        meta["why"] = "not valid serialize() data: " + "; ".join(p.notes)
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

    if p.truncated:
        findings.append(finding("blob", "php-broken", "medium", "PHP payload is broken or cut off",
                                "; ".join(p.notes) + ". What follows was not looked at.", fmt="php"))
    # a function name as a value of its own is what a chain calls; "Windows system" is only text
    callable_names = {s.strip("\\").lower() for s in p.strings}
    for ds in PHP_DANGEROUS_STRINGS:
        if ds in callable_names or ds == "<?php" and any(ds in s.lower() for s in callable_names):
            findings.append(finding(
                "blob", "php-string", "high" if p.classes else "medium",
                "Dangerous function name in PHP payload: " + ds,
                "A value of the payload is '" + ds + "'." + ("" if p.classes else " Without an object nothing calls it."),
                evidence=ds, fmt="php", refs=["phpggc"],
            ))
    return findings, meta
