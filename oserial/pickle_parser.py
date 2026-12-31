from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import pickletools

from .finding_model import finding
from .knowledge_base import PY_BENIGN_BUILTINS, PY_BENIGN_GLOBALS, PY_DANGEROUS_CALLS, PY_DANGEROUS_MODULES
# Python pickle disassembly (read-only)

_REDUCE_OPS = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"}
_STRING_OPS = {"BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8", "UNICODE", "BINSTRING", "SHORT_BINSTRING",
               "STRING", "BINBYTES", "SHORT_BINBYTES", "BINBYTES8"}

def _module_severity(mod: str, attr: str) -> Tuple[str, str]:
    """Return (severity, reason) for an imported (module, attr) pair."""
    if (mod, attr) in PY_BENIGN_GLOBALS or mod in ("builtins", "__builtin__") and attr in PY_BENIGN_BUILTINS:
        return "info", "common benign reconstruct"
    top = mod.split(".")[0]
    sev = PY_DANGEROUS_MODULES.get(mod) or PY_DANGEROUS_MODULES.get(top)
    last = attr.rsplit(".", 1)[-1]
    if sev:
        if last in ("system", "popen", "eval", "exec", "__import__", "check_output"):
            sev = "critical"
        return sev, "dangerous module '" + mod + "' attribute '" + attr + "'"
    if last in PY_DANGEROUS_CALLS:
        return "high", "dangerous callable '" + attr + "' from module '" + mod + "'"
    if last.startswith("__") and last.endswith("__"):
        return "medium", "dunder attribute '" + attr + "'"
    return "low", "class or function of the program that wrote it: " + mod + "." + attr

class _Mark:
    pass

class PickleWalk:
    """Follows the stack and the memo of the pickle machine with names only, so
    that a module name taken from the memo is seen like one written in place."""

    def __init__(self) -> None:
        self.stack: List[Any] = []
        self.memo: Dict[int, Any] = {}
        self.globals: List[Tuple[Optional[str], Optional[str]]] = []

    def _pop(self) -> Any:
        return self.stack.pop() if self.stack else None

    def _to_mark(self) -> None:
        while self.stack and not isinstance(self.stack.pop(), _Mark):
            pass

    def step(self, name: str, op: Any, arg: Any) -> None:
        if name in _STRING_OPS:
            self.stack.append(arg.decode("utf-8", "replace") if isinstance(arg, bytes) else str(arg))
        elif name == "MARK":
            self.stack.append(_Mark())
        elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
            self.memo[int(arg)] = self.stack[-1] if self.stack else None
        elif name == "MEMOIZE":
            self.memo[len(self.memo)] = self.stack[-1] if self.stack else None
        elif name in ("GET", "BINGET", "LONG_BINGET"):
            self.stack.append(self.memo.get(int(arg)))
        elif name == "DUP":
            self.stack.append(self.stack[-1] if self.stack else None)
        elif name in ("GLOBAL", "INST"):
            mod, _, attr = str(arg).partition(" ")
            self.globals.append((mod, attr))
            if name == "INST":
                self._to_mark()
            self.stack.append(None)
        elif name == "STACK_GLOBAL":
            attr, mod = self._pop(), self._pop()
            self.globals.append((mod if isinstance(mod, str) else None, attr if isinstance(attr, str) else None))
            self.stack.append(None)
        elif name in ("POP", "POP_MARK"):
            if name == "POP":
                self._pop()
            else:
                self._to_mark()
        else:
            if any(x.name == "mark" for x in op.stack_before):
                self._to_mark()
                before = [x.name for x in op.stack_before]
                for _ in range(before.index("mark")):
                    self._pop()
            else:
                for _ in op.stack_before:
                    self._pop()
            self.stack.extend([None] * len(op.stack_after))

def analyze_pickle(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    opcodes: List[Dict[str, Any]] = []
    globals_seen: List[Tuple[Optional[str], Optional[str]]] = []
    notes: List[str] = []
    proto = None
    calls = ext = False
    pos = streams = 0
    broken = ""
    # one file can hold several pickles, one after the other
    while pos < len(data) and streams < 10_000:
        walk, end = PickleWalk(), 0
        before = len(opcodes)
        try:
            for op, arg, at in pickletools.genops(data[pos:] if pos else data):
                name = op.name
                opcodes.append({"op": name, "arg": arg if arg is None or isinstance(arg, (str, int, float, bytes, bool)) else repr(arg)[:200],
                                "pos": pos + at})
                if name == "PROTO":
                    proto = arg if proto is None else max(proto, arg)
                calls = calls or name in _REDUCE_OPS
                ext = ext or name in ("EXT1", "EXT2", "EXT4")
                walk.step(name, op, arg)
                end = at + 1
        except Exception as e:  # noqa: BLE001 — pickletools raises whatever a broken stream causes
            if streams and len(opcodes) - before < 2:
                del opcodes[before:]
                notes.append(f"{len(data) - pos} byte(s) after the last pickle are not a pickle")
            else:
                globals_seen += walk.globals
                broken = f"stops at offset {opcodes[-1]['pos'] if opcodes else 0}: {type(e).__name__}: {str(e)[:160]}"
            break
        globals_seen += walk.globals
        streams += 1
        pos += end
    if not opcodes:
        return [], {"ok": False, "why": "not a valid pickle: " + broken, "opcodes": [], "notes": notes}

    findings.append(finding(
        "blob", "pickle-stream", "info",
        "Python pickle stream detected",
        "Protocol " + str(proto if proto is not None else "0 or 1") + ", " + str(max(streams, 1)) + " stream(s), " + str(len(opcodes))
        + " opcode(s), " + str(len(globals_seen)) + " import(s)"
        + (", objects are built or functions called" if calls else ""),
        fix="Never unpickle untrusted data. Prefer json / msgpack, or a restrictive Unpickler.find_class allow-list.",
        fmt="pickle", refs=["pickle", "owasp"], mitre=["T1059.006", "T1203"],
    ))

    judged = {(m, a): (_module_severity(m, a) if m and a else ("high", "")) for m, a in globals_seen}
    worst = [s for s, _ in judged.values()]
    if calls and any(s != "info" for s in worst):
        findings.append(finding(
            "blob", "pickle-reduce", "medium" if set(worst) <= {"info", "low"} else "high",
            "Pickle calls what it imports (REDUCE / INST / OBJ / NEWOBJ / BUILD)",
            "These opcodes invoke callables reconstructed from imports — the classic RCE primitive.",
            fix="Reject pickles that contain REDUCE/INST/OBJ unless produced by a trusted signer.",
            fmt="pickle", refs=["pickle"], cwe=["CWE-502", "CWE-94"],
            mitre=["T1059.006"],
        ))

    for (mod, attr), (sev, reason) in judged.items():
        if not (mod and attr):
            findings.append(finding(
                "blob", "pickle-hidden-import", "high", "Pickle import whose name is computed",
                "The name is not a plain text on the stack; ordinary programs do not write that. Known part: " + str(mod or attr or "none"),
                evidence=str(mod or attr or ""), fmt="pickle", refs=["pickle"], cwe=["CWE-502", "CWE-94"], mitre=["T1059.006"]))
            continue
        if sev == "info":
            continue
        findings.append(finding(
            "blob", "pickle-global", sev,
            ("Pickle imports " if sev == "low" else "Dangerous pickle import: ") + mod + "." + attr,
            reason + ("." if sev == "low" else ". Combined with REDUCE this can achieve arbitrary code execution."),
            fix="Block this (module, name) in Unpickler.find_class; do not unpickle untrusted data.",
            evidence=mod + " " + attr, fmt="pickle",
            refs=["pickle", "owasp"], cwe=["CWE-502", "CWE-94"],
            mitre=["T1059.006", "T1059"],
        ))
    if ext:
        findings.append(finding(
            "blob", "pickle-ext", "low", "Pickle uses EXT registry entry",
            "What it stands for is only known to the program that reads it.", fmt="pickle"))
    if broken:
        findings.append(finding(
            "blob", "pickle-broken", "high" if calls else "medium", "Pickle is broken or cut off",
            broken + ". Everything before that place would still run.", fmt="pickle", refs=["pickle"]))

    meta = {
        "ok": True, "protocol": proto, "streams": streams, "opcodes": opcodes[:500],
        "globals": [{"module": m, "attr": a} for m, a in globals_seen],
        "has_reduce": calls, "notes": notes,
        "opcode_count": len(opcodes),
    }
    return findings, meta
