from __future__ import annotations

from typing import Any, Dict, List, Optional

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# Finding model
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]
_SEV_RANK: Dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
}

MITRE: Dict[str, str] = {
    "T1190": "Exploit Public-Facing Application",
    "T1203": "Exploitation for Client Execution",
    "T1059": "Command and Scripting Interpreter",
    "T1059.006": "Command and Scripting Interpreter: Python",
    "T1059.007": "Command and Scripting Interpreter: JavaScript",
    "T1105": "Ingress Tool Transfer",
}
CWE: Dict[str, str] = {
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-94":  "Improper Control of Generation of Code ('Code Injection')",
    "CWE-915": "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
    "CWE-20":  "Improper Input Validation",
    "CWE-345": "Insufficient Verification of Data Authenticity",
    "CWE-78":  "OS Command Injection",
    "CWE-470": "Use of Externally-Controlled Input to Select Classes or Code",
}
REFS: Dict[str, str] = {
    "owasp": "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
    "cwe502": "https://cwe.mitre.org/data/definitions/502.html",
    "ysoserial": "https://github.com/frohoff/ysoserial",
    "ysonet": "https://github.com/pwntester/ysoserial.net",
    "phpggc": "https://github.com/ambionics/phpggc",
    "pickle": "https://docs.python.org/3/library/pickle.html#restricting-globals",
    "pyyaml": "https://pyyaml.org/wiki/PyYAMLDocumentation",
    "jep290": "https://openjdk.org/jeps/290",
    "viewstate": "https://learn.microsoft.com/en-us/aspnet/web-forms/overview/older-versions-getting-started/master-pages/viewstate",
    "bf": "https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-security-guide",
    "ruby": "https://ruby-doc.org/core/Marshal.html",
    "rubygad": "https://devcraft.io/2021/01/07/universal-deserialisation-gadget-for-ruby-2-x-3-x.html",
    "nodeser": "https://opsecx.com/index.php/2017/02/08/exploiting-node-js-deserialization-bug-for-remote-code-execution/",
    "jackson": "https://cowtowncoder.medium.com/on-jackson-cves-dont-panic-here-is-what-you-need-to-know-54cd0d6e8062",
    "snakeyaml": "https://github.com/snakeyaml/snakeyaml/wiki/CVE-2022-1471",
    "xstream": "https://x-stream.github.io/security.html",
}

def plain(text: Any) -> str:
    """Names inside a payload may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))

def finding(kind: str, rule: str, severity: str, title: str, detail: str = "",
            fix: str = "", evidence: str = "", location: str = "", line: int = 0,
            fmt: str = "", cwe: Optional[List[str]] = None, mitre: Optional[List[str]] = None,
            refs: Optional[List[str]] = None) -> Dict[str, Any]:
    if severity not in _SEV_PENALTY:
        severity = "info"
    return {
        "kind": kind, "rule": rule, "severity": severity, "title": plain(title),
        "detail": plain(detail), "fix": fix, "evidence": plain(evidence[:300]),
        "location": plain(location), "line": line, "format": fmt,
        "cwe": list(cwe or ["CWE-502"]), "mitre": list(mitre or ["T1190"]),
        "refs": [REFS.get(r, r) for r in (refs or ["owasp"])],
    }

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, minimum: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(minimum, 0)

def filter_findings(ff: List[Dict[str, Any]], minimum: str) -> List[Dict[str, Any]]:
    return [f for f in ff if sev_at_least(f["severity"], minimum)]

def sort_findings(ff: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(ff, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f.get("location", ""),
                                     f.get("line", 0), f.get("rule", "")))

def dedupe_findings(ff: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out: List[Dict[str, Any]] = []
    for f in ff:
        key = (f["rule"], f["title"], f.get("location", ""), f.get("line", 0), f.get("evidence", "")[:80])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out
