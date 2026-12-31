from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
import ast
import bisect
import os
import re
import time
import warnings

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

# Each rule: (id, severity, languages-or-exts, compiled regex, title, detail, fix, cwe, mitre, refs)
def _rx(p: str, flags: int = re.I | re.M) -> re.Pattern:
    return re.compile(p, flags)

SINK_RULES: List[Dict[str, Any]] = []

def _rule(rid: str, sev: str, langs: List[str], pattern: str, title: str, detail: str,
          fix: str, cwe: Optional[List[str]] = None, mitre: Optional[List[str]] = None,
          refs: Optional[List[str]] = None, flags: int = re.I | re.M, unless: str = "") -> None:
    """unless: what in the arguments of the call makes it harmless."""
    SINK_RULES.append({
        "id": rid, "severity": sev, "langs": langs, "rx": _rx(pattern, flags), "unless": _rx(unless) if unless else None,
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
      r"\b(?:c?[pP]ickle|_pickle)\s*\.\s*Unpickler\s*\(",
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
      r"\byaml\s*\.\s*(?:unsafe_|full_)?load(?:_all)?\s*\(",
      "yaml.load without SafeLoader",
      "PyYAML load() with default / FullLoader / UnsafeLoader instantiates Python objects.",
      "Use yaml.safe_load() or yaml.load(..., Loader=yaml.SafeLoader).",
      refs=["pyyaml", "owasp"], mitre=["T1059.006"], unless=r"\bC?(?:Safe|Base)Loader\b|(?:Unsafe|Full|\W)Loader\b")
_rule("py-yaml-unsafe", "critical", ["py"],
      r"\byaml\s*\.\s*load(?:_all)?\s*\([^)]*\b(?:UnsafeLoader|FullLoader|(?<!\w)C?Loader)\b(?!\s*=)",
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
_rule("java-snakeyaml", "critical", ["java", "kt", "groovy"],
      r"(?<![\w.])Yaml\s*\(",
      "SnakeYAML Yaml.load",
      "SnakeYAML SafeConstructor is required; otherwise !!javax.script RCE (CVE-2022-1471).",
      "Use new Yaml(new SafeConstructor()) or SnakeYAML 2.0+ safe defaults.",
      refs=["snakeyaml"], unless=r"SafeConstructor")
_rule("java-jackson-polymorphic", "high", ["java", "kt"],
      r"enableDefaultTyping\s*\(|activateDefaultTyping\s*\(|@JsonTypeInfo\s*\([^)]*use\s*=\s*JsonTypeInfo\.Id\.(?:CLASS|MINIMAL_CLASS)",
      "Jackson default typing / @JsonTypeInfo CLASS",
      "Polymorphic type ids let attackers pick the class to instantiate.",
      "Avoid enableDefaultTyping; use Id.NAME with an allow-list.",
      refs=["jackson"])

# ── PHP ──────────────────────────────────────────────────────
_rule("php-unserialize", "critical", ["php", "phtml"],
      r"(?<![>:\w$\\])(?<!function )unserialize\s*\(",
      "unserialize()",
      "PHP object injection via POP chains (__wakeup/__destruct).",
      "Pass allowed_classes (false or array) — PHP ≥7.0. Prefer json_decode.",
      refs=["phpggc", "owasp"], mitre=["T1190", "T1059"], unless=r"allowed_classes['\"]\s*=>\s*(?:false|\[|array)|^\s*\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b")

_rule("php-maybe-user-input", "critical", ["php"],
      r"\bunserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b",
      "unserialize() on superglobal input",
      "Directly deserializing attacker-controlled input.",
      "Never unserialize request data. Use json_decode.",
      refs=["phpggc"], cwe=["CWE-502", "CWE-20"], unless=r"allowed_classes['\"]\s*=>\s*(?:false|\[|array)")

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
      r"TypeNameHandling\s*\.\s*(?:Objects|All|Auto|Arrays)",
      "Json.NET TypeNameHandling != None",
      "$type metadata lets attackers pick the class to create.",
      "Keep TypeNameHandling.None; use custom binders with allow-lists if required.",
      refs=["ysonet"])

_rule("aspx-viewstate-mac", "critical", ["aspx", "config", "cshtml"],
      r"EnableViewStateMac\s*=\s*[\"']?false",
      "EnableViewStateMac=false",
      "MAC-less ViewState enables ysoserial.net RCE via LosFormatter.",
      "EnableViewStateMac must be true (enforced since 4.5.2). Use a unique machineKey.",
      refs=["viewstate", "ysonet"], cwe=["CWE-502", "CWE-345"])
_rule("aspx-viewstate-plain", "medium", ["aspx", "config", "cshtml"],
      r"viewStateEncryptionMode\s*=\s*[\"']?Never",
      "ViewStateEncryptionMode=Never",
      "The content of the ViewState can be read by everybody; its signature is not affected.",
      "Use Auto or Always when the ViewState holds anything confidential.",
      refs=["viewstate"], cwe=["CWE-311"])
_rule("aspx-machinekey-hardcoded", "high", ["config"],
      r"<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*[\"'][0-9A-Fa-f]{16,}",
      "Hard-coded machineKey in web.config",
      "Leaked machineKey lets attackers forge ViewState gadgets.",
      "Generate per-app keys; store in a secret manager; rotate if exposed.",
      refs=["viewstate"], cwe=["CWE-345", "CWE-798"])

# ── Ruby ─────────────────────────────────────────────────────
_rule("rb-marshal", "critical", ["rb", "rake"],
      r"\bMarshal\.(?:load|restore)\b(?!\s*=)",
      "Marshal.load / Marshal.restore",
      "Ruby Marshal on untrusted data is RCE (Gem::Requirement chain, etc.).",
      "Never Marshal.load untrusted data. Prefer JSON.",
      refs=["ruby", "rubygad"], unless=r"^\s*(?:::)?Marshal\.dump\b")
_rule("rb-yaml-load", "critical", ["rb", "rake"],
      r"\b(?:YAML|Psych)\.load\b(?!\s*=)",
      "YAML.load / Psych.load",
      "Unsafe Psych load instantiates Ruby objects (!ruby/object).",
      "Use YAML.safe_load / Psych.safe_load with permitted_classes.",
      refs=["rubygad", "owasp"], unless=r"\bsafe:\s*true|^\s*(?:YAML|Psych)\.dump\b")
_rule("rb-yaml-unsafe", "high", ["rb"],
      r"\b(?:YAML|Psych)\.unsafe_load(?:_file)?\b",
      "YAML.unsafe_load",
      "Explicitly unsafe.",
      "Replace with YAML.safe_load.")

# ── Node / JS / TS ───────────────────────────────────────────
_rule("js-node-serialize", "critical", ["js", "jsx", "ts", "tsx", "mjs", "cjs"],
      r"\brequire\s*\(\s*['\"]node-serialize['\"]\s*\)|\bfrom\s+['\"]node-serialize['\"]",
      "node-serialize is used",
      "Serialized functions ( _$$ND_FUNC$$_ ) are eval'd — RCE.",
      "Do not use node-serialize on untrusted input. Use JSON.parse.",
      refs=["nodeser"], mitre=["T1059.007"])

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
    if ext in ("rb", "rake") or path.name.lower() in ("gemfile", "rakefile"):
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

def _covered(path: Path) -> bool:
    return any(_lang_of(path) in r["langs"] for r in SINK_RULES)

def iter_source_files(root: Path, max_files: int, state: Dict[str, Any]) -> Iterable[Path]:
    follow = bool(CONFIG.get("follow_symlinks", False))
    if root.is_file():
        yield root
        return
    count, seen = 0, set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow, onerror=lambda e: state["unread"].append(f"{e.filename}: {e.strerror}")):
        real = os.path.realpath(dirpath)
        if real in seen:                        # a link that leads back
            dirnames.clear()
            continue
        seen.add(real)
        state["skipped_dirs"] += [os.path.join(dirpath, d) for d in dirnames if _should_skip_dir(d)]
        dirnames[:] = sorted(d for d in dirnames if not _should_skip_dir(d))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if not _covered(p) or not p.is_file() or fn.lower().endswith((".min.js",)):
                continue
            if count >= max_files:
                state["stopped"] = True
                return
            count += 1
            yield p

def _arguments(text: str, start: int) -> str:
    """What stands between the brackets that open at or after start, or the rest of the line."""
    i = start
    while i < len(text) and text[i] in " \t":
        i += 1
    if text[i:i + 1] != "(":
        return text[start:text.find("\n", start) if "\n" in text[start:] else len(text)]
    depth = 0
    for j in range(i, min(len(text), i + 4000)):
        depth += (text[j] in "([{") - (text[j] in ")]}")
        if depth == 0:
            return text[i + 1:j]
    return text[i + 1:i + 4000]

_COMMENT = {"py": ("#",), "rb": ("#",), "yml": ("#",), "php": ("//", "#", "*", "/*"), "aspx": ("<!--", "<%--"), "config": ("<!--",)}

def _in_comment(lang: str, line: str, col: int) -> bool:
    """A whole comment line, or behind a comment mark on the same line."""
    start = line.lstrip()
    marks = _COMMENT.get(lang, ("//", "*", "/*"))
    if start.startswith(marks):
        return True
    mark = {"py": "#", "rb": "#", "yml": "#"}.get(lang, "//" if lang not in ("aspx", "config") else "")
    head = line[:col]
    return bool(mark) and re.search(r"(?:^|\s)" + re.escape(mark), re.sub(r"'[^']*'|\"[^\"]*\"", "", head)) is not None

# rule → module and functions, for names a Python program gave them itself
_PY_CALLS = {
    "py-pickle-loads": ("pickle", ("load", "loads")), "py-pickle-Unpickler": ("pickle", ("Unpickler",)),
    "py-cPickle": ("cPickle", ("load", "loads")), "py-yaml-load": ("yaml", ("load", "load_all", "unsafe_load", "unsafe_load_all", "full_load", "full_load_all")),
    "py-jsonpickle": ("jsonpickle", ("decode", "loads", "load")), "py-dill": ("dill", ("load", "loads")),
}

def _python_calls(text: str) -> Optional[List[Tuple[str, int, str]]]:
    """(rule, line, detail) of every call, under whatever name it was imported. None: not this Python."""
    if not re.search(r"pickle|yaml|dill|Pickle", text):
        return []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    modules: Dict[str, str] = {}
    names: Dict[str, Tuple[str, str]] = {}
    same = {"_pickle": "cPickle"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                modules[a.asname or a.name] = same.get(a.name, a.name)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                names[a.asname or a.name] = (same.get(node.module, node.module), a.name)
                if node.module == "six.moves":
                    modules[a.asname or a.name] = a.name
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id in modules:
            what = (modules[fn.value.id], fn.attr)
        elif isinstance(fn, ast.Name) and fn.id in names:
            what = names[fn.id]
        else:
            continue
        for rule, (mod, funcs) in _PY_CALLS.items():
            if what[0] != mod or what[1] not in funcs:
                continue
            if rule == "py-yaml-load" and what[1].startswith("load"):
                loader = next((ast.unparse(k.value) for k in node.keywords if k.arg == "Loader"),
                              ast.unparse(node.args[1]) if len(node.args) > 1 else "") if hasattr(ast, "unparse") else ast.dump(node)
                if re.search(r"(?:Safe|Base|RoundTrip)\w*Loader", loader):
                    break
                if loader:
                    out.append(("py-yaml-unsafe", node.lineno, loader))
                    break
            out.append((rule, node.lineno, ""))
    return out

def _read_source(path: Path) -> str:
    raw = path.read_bytes()
    for bom, enc in ((b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"), (b"\xef\xbb\xbf", "utf-8-sig")):
        if raw.startswith(bom):
            return raw.decode(enc, "replace")
    if b"\0" in raw[:2048]:
        raise ValueError("not a text file")
    return raw.decode("utf-8", "replace")

def scan_file(path: Path) -> List[Dict[str, Any]]:
    """Raises OSError or ValueError if the file was not looked at."""
    max_kb = int(CONFIG.get("max_file_kb", 1024))
    if path.stat().st_size > max_kb * 1024:
        raise ValueError(f"above {max_kb} KB (setting max_file_kb)")
    text = _read_source(path)
    lang = _lang_of(path)
    findings: List[Dict[str, Any]] = []
    lines = text.splitlines()

    def add(rule: Dict[str, Any], line_no: int, fallback: str) -> None:
        snippet = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else fallback
        findings.append(finding(
            "sink", rule["id"], rule["severity"], rule["title"],
            rule["detail"], fix=rule["fix"], evidence=snippet[:240],
            location=str(path), line=line_no, fmt=lang,
            cwe=rule["cwe"], mitre=rule["mitre"], refs=rule["refs"],
        ))

    if lang == "py":
        calls = _python_calls(text)
        if calls is not None:
            by_id = {r["id"]: r for r in SINK_RULES}
            for rid, line_no, detail in calls:
                add(by_id[rid], line_no, detail)
            return findings
    names = {lang, path.suffix.lower().lstrip(".")}
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    for rule in SINK_RULES:
        if not names & set(rule["langs"]):
            continue
        first = None
        for m in rule["rx"].finditer(text):
            if first and rule["id"] == "yaml-tag-in-repo":
                more += 1
                continue
            line_no = bisect.bisect_right(starts, m.start())
            line = text[starts[line_no - 1]:].split("\n", 1)[0]
            if _in_comment(lang, line, m.start() - starts[line_no - 1]):
                continue
            if rule["unless"]:
                bracket = m.end() - 1 if m.group(0).endswith("(") else m.end()
                if rule["unless"].search(_arguments(text, bracket)):
                    continue
            add(rule, line_no, m.group(0)[:160])
            first, more = findings[-1], 0
        if first and more:                      # a data file repeats its tag for every entry
            first["detail"] += f" {more} more such tag(s) in this file."
    return findings

def scan_tree(root: str) -> Dict[str, Any]:
    t0 = time.time()
    base = Path(root.strip().strip("'\"")).expanduser().resolve()
    if not base.exists():
        return {"kind": "scan", "root": str(base), "error": "path not found",
                "findings": [], "grade": compute_grade([], judged=False), "files_scanned": 0}
    if base.is_file() and not _covered(base):
        return {"kind": "scan", "root": str(base), "error": "no rule for this kind of file; use the blob inspector for data",
                "findings": [], "grade": compute_grade([], judged=False), "files_scanned": 0}
    max_files = int(CONFIG.get("max_files", 20000))
    findings: List[Dict[str, Any]] = []
    files = 0
    state: Dict[str, Any] = {"unread": [], "skipped_dirs": [], "stopped": False}
    for p in iter_source_files(base, max_files, state):
        try:
            findings.extend(scan_file(p))
            files += 1
        except (OSError, ValueError) as e:
            state["unread"].append(f"{p}: {getattr(e, 'strerror', None) or e}")
    findings = sort_findings(dedupe_findings(findings))
    by_sev = {s: 0 for s in SEVERITIES}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    notes = []
    if not files:
        notes.append("No source file with a rule was found, so nothing was judged.")
    if state["stopped"]:
        notes.append(f"Stopped after {max_files} files (setting max_files): the rest was not looked at.")
    if state["unread"]:
        notes.append(f"{len(state['unread'])} file(s) or folder(s) not looked at, e.g. {state['unread'][0]}")
    if state["skipped_dirs"]:
        notes.append(f"{len(state['skipped_dirs'])} folder(s) of others or hidden left out (setting skip_vendor), e.g. {state['skipped_dirs'][0]}")
    return {
        "kind": "scan",
        "root": str(base),
        "files_scanned": files,
        "errors": len(state["unread"]),
        "not_scanned": state["unread"],
        "skipped_dirs": state["skipped_dirs"],
        "notes": notes,
        "findings": findings,
        "by_severity": by_sev,
        "rules_loaded": len(SINK_RULES),
        "grade": compute_grade(findings, judged=files > 0),
        "elapsed_ms": int((time.time() - t0) * 1000),
        "generated": stamp(),
    }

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
