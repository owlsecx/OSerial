from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
import os
import re
import time

from .config import CONFIG
from .finding_model import SEVERITIES, dedupe_findings, finding, sort_findings
from .grading import compute_grade
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# Source-code sink scanner
# ═══════════════════════════════════════════════════════════════


SKIP_DIRS = {
    ".git", ".hg", ".svn", ".idea", ".vscode", "__pycache__", "node_modules",
    "vendor", "venv", ".venv", "dist", "build", "target", "bin", "obj",
    ".tox", ".mypy_cache", ".pytest_cache", "Pods", "Carthage",
    "bower_components", ".gradle", ".nuget", "packages",
}

SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".avi", ".mov",
    ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".ear",
    ".class", ".o", ".so", ".dll", ".exe", ".dylib", ".pdf", ".doc", ".docx",
    ".xls", ".xlsx", ".ppt", ".pptx", ".pyc", ".pyo", ".whl", ".egg",
    ".min.js", ".min.css", ".map", ".lock",
}

SCAN_EXTS = {
    ".py", ".pyw", ".java", ".kt", ".kts", ".scala", ".php", ".phtml",
    ".cs", ".vb", ".aspx", ".ascx", ".ashx", ".cshtml", ".vbhtml",
    ".rb", ".rake", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".go", ".xml", ".yml", ".yaml", ".json", ".config", ".cfm",
    ".groovy", ".gradle", ".clj", ".cljs", ".pl", ".pm", ".t",
}

# Each rule: (id, severity, languages-or-exts, compiled regex, title, detail, fix, cwe, mitre, refs)
def _rx(p: str, flags: int = re.I | re.M) -> re.Pattern:
    return re.compile(p, flags)

SINK_RULES: List[Dict[str, Any]] = []

def _rule(rid: str, sev: str, langs: List[str], pattern: str, title: str, detail: str,
          fix: str, cwe: Optional[List[str]] = None, mitre: Optional[List[str]] = None,
          refs: Optional[List[str]] = None, flags: int = re.I | re.M) -> None:
    SINK_RULES.append({
        "id": rid, "severity": sev, "langs": langs, "rx": _rx(pattern, flags),
        "title": title, "detail": detail, "fix": fix,
        "cwe": cwe or ["CWE-502"], "mitre": mitre or ["T1190"],
        "refs": refs or ["owasp"],
    })

# ── Python ──────────────────────────────────────────────────
_rule("py-pickle-loads", "critical", ["py"],
      r"\bpickle\s*\.\s*(loads|load)\s*\(",
      "pickle.loads / pickle.load",
      "Unpickling untrusted data executes arbitrary REDUCE callables.",
      "Never unpickle untrusted input. Prefer json. Use a restricted Unpickler.find_class allow-list if unavoidable.",
      refs=["pickle", "owasp"], mitre=["T1059.006"])
_rule("py-pickle-Unpickler", "critical", ["py"],
      r"\bpickle\s*\.\s*Unpickler\s*\(",
      "pickle.Unpickler(...)",
      "Direct Unpickler on untrusted streams is equivalent to loads().",
      "Subclass Unpickler and override find_class with an allow-list.",
      refs=["pickle"])
_rule("py-cPickle", "critical", ["py"],
      r"\b(?:cPickle|_pickle)\s*\.\s*(loads|load)\s*\(",
      "cPickle / _pickle.loads",
      "Legacy / C-accelerated pickle — same RCE risk.",
      "Do not unpickle untrusted data.", refs=["pickle"])
_rule("py-yaml-load", "critical", ["py"],
      r"\byaml\s*\.\s*load\s*\((?![\s\S]{0,80}Loader\s*=\s*yaml\.(?:Safe|CSafe)Loader)",
      "yaml.load without SafeLoader",
      "PyYAML load() with default / FullLoader / UnsafeLoader instantiates Python objects.",
      "Use yaml.safe_load() or yaml.load(..., Loader=yaml.SafeLoader).",
      refs=["pyyaml", "owasp"], mitre=["T1059.006"])
_rule("py-yaml-unsafe", "critical", ["py"],
      r"\byaml\s*\.\s*load\s*\([^)]*Loader\s*=\s*yaml\.(?:UnsafeLoader|FullLoader|Loader)",
      "yaml.load with UnsafeLoader / FullLoader / Loader",
      "Explicit unsafe / full loader allows arbitrary Python object construction.",
      "Replace with yaml.SafeLoader / yaml.safe_load().", refs=["pyyaml"])
_rule("py-jsonpickle", "critical", ["py"],
      r"\bjsonpickle\s*\.\s*(?:decode|loads?)\s*\(",
      "jsonpickle.decode / loads",
      "jsonpickle reconstructs arbitrary Python objects from JSON.",
      "Avoid jsonpickle on untrusted data; use json.loads.", refs=["owasp"])
_rule("py-dill", "critical", ["py"],
      r"\bdill\s*\.\s*(loads|load)\s*\(",
      "dill.loads / dill.load",
      "dill extends pickle and is equally unsafe on untrusted input.",
      "Do not dill.load untrusted data.", refs=["pickle"])

# ── Java / Kotlin ────────────────────────────────────────────
_rule("java-ois", "critical", ["java", "kt", "kts", "scala", "groovy"],
      r"\bnew\s+ObjectInputStream\s*\(|\bObjectInputStream\s*\.\s*readObject\s*\(|\breadUnshared\s*\(",
      "ObjectInputStream.readObject",
      "Java native deserialization — gadget-chain RCE (ysoserial).",
      "Apply JEP 290 ObjectInputFilter allow-lists; prefer JSON. Look for look-ahead / SerialKiller.",
      refs=["jep290", "ysoserial", "owasp"])
_rule("java-xmldecoder", "critical", ["java", "kt"],
      r"\bXMLDecoder\s*\(|\bxmlDecoder\s*\.\s*readObject\s*\(",
      "java.beans.XMLDecoder",
      "XMLDecoder executes method calls from XML — RCE.",
      "Never decode untrusted XML with XMLDecoder.", refs=["owasp"])
_rule("java-xstream", "high", ["java", "kt", "groovy"],
      r"\bXStream\s*\(|\bxstream\s*\.\s*fromXML\s*\(",
      "XStream.fromXML",
      "XStream instantiates arbitrary classes unless locked down.",
      "xstream.addPermission(NoTypePermission.NONE) + allow-list. Upgrade past CVE-2021-3914x.",
      refs=["xstream"])
_rule("java-snakeyaml", "critical", ["java", "kt", "groovy", "yml", "yaml"],
      r"\bnew\s+Yaml\s*\(|\bYaml\s*\(\s*new\s+Constructor|\.load(?:As)?\s*\(",
      "SnakeYAML Yaml.load",
      "SnakeYAML SafeConstructor is required; otherwise !!javax.script RCE (CVE-2022-1471).",
      "Use new Yaml(new SafeConstructor()) or SnakeYAML 2.0+ safe defaults.",
      refs=["snakeyaml"])
_rule("java-jackson-polymorphic", "high", ["java", "kt"],
      r"enableDefaultTyping\s*\(|activateDefaultTyping\s*\(|@JsonTypeInfo\s*\([^)]*use\s*=\s*JsonTypeInfo\.Id\.(?:CLASS|MINIMAL_CLASS)",
      "Jackson default typing / @JsonTypeInfo CLASS",
      "Polymorphic type ids let attackers pick the class to instantiate.",
      "Avoid enableDefaultTyping; use Id.NAME with an allow-list.",
      refs=["jackson"])

# ── PHP ──────────────────────────────────────────────────────
_rule("php-unserialize", "critical", ["php", "phtml"],
      r"\bunserialize\s*\(",
      "unserialize()",
      "PHP object injection via POP chains (__wakeup/__destruct).",
      "Pass allowed_classes (false or array) — PHP ≥7.0. Prefer json_decode.",
      refs=["phpggc", "owasp"], mitre=["T1190", "T1059"])

_rule("php-maybe-user-input", "high", ["php"],
      r"\bunserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b",
      "unserialize() on superglobal input",
      "Directly deserializing attacker-controlled input.",
      "Never unserialize request data. Use json_decode.",
      refs=["phpggc"], cwe=["CWE-502", "CWE-20"])

# ── .NET / ASP.NET ───────────────────────────────────────────
_rule("cs-binaryformatter", "critical", ["cs", "vb"],
      r"\bBinaryFormatter\s*\(|\bBinaryFormatter[\s\S]{0,80}\.Deserialize\s*\(",
      "BinaryFormatter.Deserialize",
      "BinaryFormatter is obsolete and unsafe for untrusted data.",
      "Migrate to System.Text.Json / DataContractSerializer. See MS BF security guide.",
      refs=["bf", "ysonet"])
_rule("cs-sof", "critical", ["cs"],
      r"\bSoapFormatter\s*\(|\bNetDataContractSerializer\s*\(|\bLosFormatter\s*\(|\bObjectStateFormatter\s*\(",
      "SoapFormatter / NetDataContractSerializer / LosFormatter",
      "These share BinaryFormatter's type-resolution attack surface.",
      "Do not deserialize untrusted payloads with these formatters.",
      refs=["bf", "ysonet"])

_rule("cs-json-typename", "high", ["cs"],
      r"TypeNameHandling\s*\.\s*(?:Objects|All|Auto|Arrays)|JsonSerializerSettings[\s\S]{0,200}TypeNameHandling",
      "Json.NET TypeNameHandling != None",
      "$type metadata lets attackers pick the class to create.",
      "Keep TypeNameHandling.None; use custom binders with allow-lists if required.",
      refs=["ysonet"])

_rule("aspx-viewstate-mac", "critical", ["aspx", "config", "cshtml"],
      r"EnableViewStateMac\s*=\s*[\"']?false|viewStateEncryptionMode\s*=\s*[\"']?Never",
      "EnableViewStateMac=false / ViewStateEncryptionMode=Never",
      "MAC-less ViewState enables ysoserial.net RCE via LosFormatter.",
      "EnableViewStateMac must be true (enforced since 4.5.2). Use a unique machineKey.",
      refs=["viewstate", "ysonet"], cwe=["CWE-502", "CWE-345"])
_rule("aspx-machinekey-hardcoded", "high", ["config"],
      r"<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*[\"'][0-9A-Fa-f]{16,}",
      "Hard-coded machineKey in web.config",
      "Leaked machineKey lets attackers forge ViewState gadgets.",
      "Generate per-app keys; store in a secret manager; rotate if exposed.",
      refs=["viewstate"], cwe=["CWE-345", "CWE-798"])

# ── Ruby ─────────────────────────────────────────────────────
_rule("rb-marshal", "critical", ["rb", "rake"],
      r"\bMarshal(?:\.load|\.restore)\s*\(",
      "Marshal.load / Marshal.restore",
      "Ruby Marshal on untrusted data is RCE (Gem::Requirement chain, etc.).",
      "Never Marshal.load untrusted data. Prefer JSON.",
      refs=["ruby", "rubygad"])
_rule("rb-yaml-load", "critical", ["rb", "rake", "yml", "yaml"],
      r"\bYAML\.load\s*\(|\bPsych\.load\s*\(",
      "YAML.load / Psych.load",
      "Unsafe Psych load instantiates Ruby objects (!ruby/object).",
      "Use YAML.safe_load / Psych.safe_load with permitted_classes.",
      refs=["rubygad", "owasp"])
_rule("rb-yaml-unsafe", "high", ["rb"],
      r"\bYAML\.unsafe_load\s*\(|\bPsych\.unsafe_load\s*\(",
      "YAML.unsafe_load",
      "Explicitly unsafe.",
      "Replace with YAML.safe_load.")

# ── Node / JS / TS ───────────────────────────────────────────
_rule("js-node-serialize", "critical", ["js", "jsx", "ts", "tsx", "mjs", "cjs"],
      r"\brequire\s*\(\s*['\"]node-serialize['\"]\s*\)|\bunserialize\s*\(",
      "node-serialize unserialize()",
      "Serialized functions ( _$$ND_FUNC$$_ ) are eval'd — RCE.",
      "Do not use node-serialize on untrusted input. Use JSON.parse.",
      refs=["nodeser"], mitre=["T1059.007"])

# ── Go ───────────────────────────────────────────────────────

# ── Config / generic YAML tags in source trees ───────────────
_rule("yaml-tag-in-repo", "high", ["yml", "yaml"],
      r"!!python/object|!!python/object/apply|!ruby/object:|!!javax\.script|!!java\.lang\.ProcessBuilder",
      "Unsafe YAML tag committed in repository",
      "A checked-in unsafe tag may be loaded by an unsafe parser at runtime.",
      "Remove the tag; ensure loaders use safe schemas.",
      refs=["pyyaml", "snakeyaml", "rubygad"])

def _lang_of(path: Path) -> str:
    ext = path.suffix.lower().lstrip(".")
    if ext in ("py", "pyw"):
        return "py"
    if ext in ("java",):
        return "java"
    if ext in ("kt", "kts"):
        return "kt"
    if ext in ("scala",):
        return "scala"
    if ext in ("groovy", "gradle"):
        return "groovy"
    if ext in ("php", "phtml"):
        return "php"
    if ext in ("cs", "vb"):
        return "cs"
    if ext in ("aspx", "ascx", "ashx", "cshtml", "vbhtml"):
        return "aspx"
    if ext in ("config",) or path.name.lower() in ("web.config", "app.config"):
        return "config"
    if ext in ("rb", "rake"):
        return "rb"
    if ext in ("js", "jsx", "mjs", "cjs"):
        return "js"
    if ext in ("ts", "tsx"):
        return "ts"
    if ext in ("go",):
        return "go"
    if ext in ("yml", "yaml"):
        return "yml"
    if ext in ("xml",):
        return "xml"
    if ext in ("json",):
        return "json"
    return ext

def _should_skip_dir(name: str) -> bool:
    if not CONFIG.get("skip_vendor", True):
        return name.startswith(".") and name not in (".", "..")
    return name in SKIP_DIRS or name.startswith(".")

def iter_source_files(root: Path, max_files: int) -> Iterable[Path]:
    count = 0
    follow = bool(CONFIG.get("follow_symlinks", False))
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow):
        dirnames[:] = [d for d in dirnames if not _should_skip_dir(d)]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix.lower() in SKIP_EXTS:
                continue
            # allow extensionless web.config etc.
            if p.suffix.lower() not in SCAN_EXTS and p.name.lower() not in ("web.config", "app.config", "Gemfile"):
                continue
            yield p
            count += 1
            if count >= max_files:
                return

def scan_file(path: Path) -> List[Dict[str, Any]]:
    max_kb = int(CONFIG.get("max_file_kb", 1024))
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size > max_kb * 1024 or size == 0:
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeError):
        return []
    # Skip obviously-binary
    if "\x00" in text[:2048]:
        return []
    lang = _lang_of(path)
    findings: List[Dict[str, Any]] = []
    lines = text.splitlines()
    for rule in SINK_RULES:
        if lang not in rule["langs"] and "*" not in rule["langs"]:
            # also allow 'config' match by filename
            if not (lang == "config" and "config" in rule["langs"]):
                if not (path.name.lower() == "web.config" and "config" in rule["langs"]):
                    continue
        for m in rule["rx"].finditer(text):
            # Compute 1-based line number
            line_no = text.count("\n", 0, m.start()) + 1
            snippet = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else m.group(0)[:160]
            # Soft-suppress the "good" allowed_classes=false info if critical unserialize also matched same line
            findings.append(finding(
                "sink", rule["id"], rule["severity"], rule["title"],
                rule["detail"], fix=rule["fix"], evidence=snippet[:240],
                location=str(path), line=line_no, fmt=lang,
                cwe=rule["cwe"], mitre=rule["mitre"], refs=rule["refs"],
            ))
    return findings

def scan_tree(root: str) -> Dict[str, Any]:
    t0 = time.time()
    base = Path(root.strip().strip("'\"")).expanduser().resolve()
    if not base.exists():
        return {"kind": "scan", "root": str(base), "error": "path not found",
                "findings": [], "grade": compute_grade([]), "files_scanned": 0}
    max_files = int(CONFIG.get("max_files", 20000))
    findings: List[Dict[str, Any]] = []
    files = 0
    errors = 0
    for p in iter_source_files(base, max_files):
        files += 1
        try:
            findings.extend(scan_file(p))
        except Exception:  # noqa: BLE001
            errors += 1
    findings = sort_findings(dedupe_findings(findings))
    # Downgrade duplicate info-level "allowed_classes=false" next to critical on same line
    findings = _suppress_benign(findings)
    grade = compute_grade(findings)
    by_sev = {s: 0 for s in SEVERITIES}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    return {
        "kind": "scan",
        "root": str(base),
        "files_scanned": files,
        "errors": errors,
        "findings": findings,
        "by_severity": by_sev,
        "rules_loaded": len(SINK_RULES),
        "grade": grade,
        "elapsed_ms": int((time.time() - t0) * 1000),
        "generated": stamp(),
    }

def _suppress_benign(ff: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for f in ff:
        if f["rule"] == "php-unserialize" and "allowed_classes" in f.get("evidence", ""):
            f = dict(f); f["severity"] = "info"
            f["title"] = "unserialize() with allowed_classes restriction"
        out.append(f)
    return out

def list_rules() -> List[Dict[str, Any]]:
    out = []
    for r in SINK_RULES:
        out.append({
            "id": r["id"], "severity": r["severity"], "langs": r["langs"],
            "title": r["title"], "cwe": r["cwe"], "mitre": r["mitre"],
        })
    for rid, sev, title in [
        ("java-gadget", "critical", "Java ysoserial gadget class names"),
        ("pickle-global", "critical", "Pickle GLOBAL to dangerous module"),
        ("pickle-reduce", "high", "Pickle REDUCE/INST/OBJ opcodes"),
        ("php-gadget", "critical", "PHP phpggc gadget class"),
        ("php-magic", "high", "PHP POP magic method reference"),
        ("dotnet-gadget", "critical", ".NET ysoserial.net gadget"),
        ("viewstate-gadget", "critical", "ViewState embedded gadget"),
        ("ruby-gadget", "critical", "Ruby Marshal gadget"),
        ("yaml-tag", "critical", "Unsafe YAML type tag"),
        ("node-serialize", "critical", "node-serialize IIFE marker"),
        ("json-type", "high", "Polymorphic JSON type hint"),
    ]:
        out.append({"id": rid, "severity": sev, "langs": ["blob"], "title": title,
                    "cwe": ["CWE-502"], "mitre": ["T1190"]})
    return out
