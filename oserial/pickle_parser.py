from __future__ import annotations

from typing import Any, Dict, List, Tuple
import pickletools

from .finding_model import finding
from .knowledge_base import PY_BENIGN_GLOBALS, PY_DANGEROUS_CALLS, PY_DANGEROUS_MODULES

# ═══════════════════════════════════════════════════════════════
# Python pickle disassembly (read-only)
# ═══════════════════════════════════════════════════════════════


_REDUCE_OPS = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"}
_GLOBAL_OPS = {"GLOBAL", "STACK_GLOBAL", "EXT1", "EXT2", "EXT4"}

def _module_severity(mod: str, attr: str) -> Tuple[str, str]:
    """Return (severity, reason) for an imported (module, attr) pair."""
    if (mod, attr) in PY_BENIGN_GLOBALS:
        return "info", "common benign reconstruct"
    top = mod.split(".")[0]
    sev = PY_DANGEROUS_MODULES.get(mod) or PY_DANGEROUS_MODULES.get(top)
    if sev:
        if attr in PY_DANGEROUS_CALLS or attr.startswith("__"):
            sev = "critical" if sev != "critical" and attr in ("system", "popen", "eval", "exec",
                                                              "__import__", "check_output") else sev
        return sev, "dangerous module '" + mod + "' attribute '" + attr + "'"
    if attr in PY_DANGEROUS_CALLS:
        return "high", "dangerous callable '" + attr + "' from module '" + mod + "'"
    if attr.startswith("__") and attr.endswith("__"):
        return "medium", "dunder attribute '" + attr + "'"
    return "low", "GLOBAL import " + mod + "." + attr

def analyze_pickle(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    opcodes: List[Dict[str, Any]] = []
    globals_seen: List[Tuple[str, str]] = []
    notes: List[str] = []
    proto = None
    has_reduce = False
    try:
        for op, arg, pos in pickletools.genops(data):
            name = op.name
            entry = {"op": name, "arg": None if arg is None else (repr(arg)[:200] if not isinstance(arg, (str, int, float, bytes, bool)) else arg),
                     "pos": pos}
            opcodes.append(entry)
            if name == "PROTO" and isinstance(arg, int):
                proto = arg
            if name == "GLOBAL" and isinstance(arg, str):
                cleaned = arg.replace("\n", " ").strip()
                parts = cleaned.split(None, 1)
                if len(parts) == 2:
                    mod, attr = parts[0], parts[1]
                    globals_seen.append((mod, attr))
                elif len(parts) == 1 and "." in parts[0]:
                    mod, attr = parts[0].rsplit(".", 1)
                    globals_seen.append((mod, attr))
            elif name == "STACK_GLOBAL":
                # STACK_GLOBAL pops two strings; we cannot recover them from genops alone.
                # Mark presence; a second pass below tries to recover from preceding SHORT_BINUNICODE etc.
                notes.append("STACK_GLOBAL at offset " + str(pos))
            if name in _REDUCE_OPS:
                has_reduce = True
    except Exception as e:  # noqa: BLE001
        notes.append("disassembly stopped: " + type(e).__name__ + ": " + str(e)[:160])
        if not opcodes:
            findings.append(finding("blob", "pickle-bad", "info", "Bytes do not look like a valid pickle",
                                    str(e)[:200], fmt="pickle"))
            return findings, {"ok": False, "opcodes": [], "notes": notes}

    # Recover STACK_GLOBAL module/attr pairs from preceding unicode pushes
    stack_pairs = _recover_stack_globals(opcodes)
    globals_seen.extend(stack_pairs)

    findings.append(finding(
        "blob", "pickle-stream", "info",
        "Python pickle stream detected",
        "Protocol " + str(proto if proto is not None else "?") + ", " + str(len(opcodes))
        + " opcode(s), " + str(len(globals_seen)) + " GLOBAL import(s)"
        + (", REDUCE/INST/OBJ present" if has_reduce else ""),
        fix="Never unpickle untrusted data. Prefer json / msgpack, or a restrictive Unpickler.find_class allow-list.",
        fmt="pickle", refs=["pickle", "owasp"], mitre=["T1059.006", "T1203"],
    ))

    if has_reduce:
        findings.append(finding(
            "blob", "pickle-reduce", "high",
            "Pickle contains REDUCE / INST / OBJ / NEWOBJ / BUILD",
            "These opcodes invoke callables reconstructed from GLOBAL imports — the classic RCE primitive.",
            fix="Reject pickles that contain REDUCE/INST/OBJ unless produced by a trusted signer.",
            fmt="pickle", refs=["pickle"], cwe=["CWE-502", "CWE-94"],
            mitre=["T1059.006"],
        ))

    for mod, attr in globals_seen:
        sev, reason = _module_severity(mod, attr)
        if sev == "info":
            continue
        findings.append(finding(
            "blob", "pickle-global", sev,
            "Dangerous pickle GLOBAL: " + mod + "." + attr,
            reason + ". Combined with REDUCE this can achieve arbitrary code execution.",
            fix="Block this (module, name) in Unpickler.find_class; do not unpickle untrusted data.",
            evidence=mod + " " + attr, fmt="pickle",
            refs=["pickle", "owasp"], cwe=["CWE-502", "CWE-94"],
            mitre=["T1059.006", "T1059"],
        ))

    # Mark EXT references (copyreg permanent ids) as informational
    for op in opcodes:
        if op["op"] in ("EXT1", "EXT2", "EXT4"):
            findings.append(finding(
                "blob", "pickle-ext", "low",
                "Pickle uses EXT registry entry",
                "EXT opcode references copyreg registry id " + repr(op["arg"]) + ".",
                fmt="pickle",
            ))
            break

    meta = {
        "ok": True, "protocol": proto, "opcodes": opcodes[:500],
        "globals": [{"module": m, "attr": a} for m, a in globals_seen],
        "has_reduce": has_reduce, "notes": notes,
        "opcode_count": len(opcodes),
    }
    return findings, meta

def _recover_stack_globals(opcodes: List[Dict[str, Any]]) -> List[Tuple[str, str]]:
    """Walk opcodes; when STACK_GLOBAL appears, take the two most recent
    string-valued pushes as (module, attr)."""
    push_ops = {"BINUNICODE", "SHORT_BINUNICODE", "UNICODE", "BINSTRING", "SHORT_BINSTRING",
                "STRING", "BINBYTES", "SHORT_BINBYTES"}
    out: List[Tuple[str, str]] = []
    stack: List[str] = []
    for op in opcodes:
        name = op["op"]
        if name in push_ops and isinstance(op["arg"], (str, bytes)):
            val = op["arg"].decode("utf-8", "replace") if isinstance(op["arg"], bytes) else op["arg"]
            stack.append(val)
            if len(stack) > 8:
                stack = stack[-8:]
        elif name == "STACK_GLOBAL":
            if len(stack) >= 2:
                mod, attr = stack[-2], stack[-1]
                out.append((mod, attr))
            stack = stack[:-2] if len(stack) >= 2 else []
        elif name in ("MARK", "POP", "POP_MARK", "APPEND", "APPENDS", "SETITEM", "SETITEMS",
                      "TUPLE", "TUPLE1", "TUPLE2", "TUPLE3", "LIST", "DICT", "EMPTY_LIST",
                      "EMPTY_DICT", "EMPTY_TUPLE", "EMPTY_SET", "FROZENSET"):
            # leave stack alone for simplicity
            pass
    return out
