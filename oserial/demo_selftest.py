from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import base64
import shutil
import struct
import tempfile

from .blob_orchestrator import analyze_blob
from .colour_design_system import C, color
from .finding_model import sev_label
from .grading import grade_color
from .java_parser import _SC_SERIALIZABLE, _TC_CLASSDESC, _TC_ENDBLOCKDATA, _TC_NULL, _TC_STRING
from .renderers import render_scan_report
from .ruby_parser import _RUBY_OBJECT, _RUBY_SYMBOL
from .source_sink_scanner import scan_tree
from .ui_primitives import Spinner, hint, info, ok, print_header, section, warn

# ═══════════════════════════════════════════════════════════════
# Demo — synthetic blobs + vulnerable source tree
# ═══════════════════════════════════════════════════════════════


def _craft_pickle() -> bytes:
    """Craft a pickle that pickletools can disassemble showing GLOBAL os.system + REDUCE.
    Built as raw opcodes — we never call pickle.dumps with a real callable that executes.
    Protocol 0 (ASCII) for clarity:
      c os\\nsystem\\n  GLOBAL
      Vwhoami\\n        UNICODE
      p0\\n             PUT
      \\x85             TUPLE1  (proto 2+) — use (Vwhoami\\ntR. for proto 0
    Protocol 0 REDUCE form:  c os\\nsystem\\n ( Vwhoami\\n t R .
    """
    # Protocol 0 — fully ASCII, safe to embed
    return b"cos\nsystem\n(Vwhoami\ntR."

def _craft_pickle_proto2() -> bytes:
    """Protocol 2 binary pickle with STACK_GLOBAL-style GLOBAL + REDUCE."""
    # PROTO 2 | GLOBAL 'subprocess' 'check_output' | BINUNICODE 'id' | TUPLE1 | REDUCE | STOP
    return (b"\x80\x02"
            b"csubprocess\ncheck_output\n"
            b"U\x02id"
            b"\x85"   # TUPLE1
            b"R"      # REDUCE
            b".")

def _craft_java() -> bytes:
    """Minimal Java serialization stream with a CommonsCollections gadget class name
    embedded as a TC_STRING and a TC_CLASSDESC for InvokerTransformer."""
    def u16(n: int) -> bytes:
        return struct.pack(">H", n)
    def i64(n: int) -> bytes:
        return struct.pack(">q", n)
    def utf(s: str) -> bytes:
        b = s.encode("utf-8")
        return u16(len(b)) + b
    magic = b"\xac\xed\x00\x05"
    # TC_CLASSDESC for org.apache.commons.collections.functors.InvokerTransformer
    name = "org.apache.commons.collections.functors.InvokerTransformer"
    classdesc = (
        bytes([_TC_CLASSDESC]) + utf(name) + i64(0x1234567890ABCDEF) +
        bytes([_SC_SERIALIZABLE]) + u16(0) +  # no fields
        bytes([_TC_ENDBLOCKDATA]) + bytes([_TC_NULL])  # no annotation, no super
    )
    # TC_STRING with ysoserial marker
    marker = "ysoserial/Pwner"
    tcstr = bytes([_TC_STRING]) + utf(marker)
    # TC_STRING with Runtime.exec hint
    runtime = bytes([_TC_STRING]) + utf("java.lang.Runtime")
    return magic + classdesc + tcstr + runtime

def _craft_php() -> bytes:
    # O:32:"Monolog\\Handler\\SyslogUdpHandler":1:{s:8:"__wakeup";s:6:"system";}
    # Use a simpler well-formed object referencing __wakeup and a known gadget class.
    return (b'O:33:"Monolog\\Handler\\SyslogUdpHandler":2:{'
            b's:8:"__wakeup";s:6:"system";'
            b's:3:"cmd";s:2:"id";}')

def _craft_ruby() -> bytes:
    """Ruby Marshal 4.8 containing Gem::Requirement (universal gadget).
    Hand-rolled: 04 08 o : gem_name 0
      type OBJECT (o), symbol Gem::Requirement, 0 ivars
    """
    def fixnum(n: int) -> bytes:
        if n == 0:
            return b"\x00"
        if 1 <= n <= 122:
            return bytes([n + 5])
        raise ValueError("demo only small fixnum")
    def rstring(s: str, t: int = _RUBY_SYMBOL) -> bytes:
        b = s.encode("utf-8")
        return bytes([t]) + fixnum(len(b)) + b
    # o :15Gem::Requirement 0
    name = "Gem::Requirement"
    return (b"\x04\x08" + bytes([_RUBY_OBJECT]) + rstring(name) + fixnum(0))

def _craft_yaml() -> bytes:
    return (b"!!python/object/apply:os.system\n"
            b"- cat /etc/passwd\n")

def _craft_node() -> bytes:
    return (b'{"rce":"_$$ND_FUNC$$_function(){'
            b"require('child_process').exec('id',function(){});"
            b'}()"}')

def _craft_viewstate() -> bytes:
    # FF 01 preamble + ASCII-encoded ObjectDataProvider type name (synthetic)
    body = b"System.Windows.Data.ObjectDataProvider"
    return b"\xff\x01" + body + b"\x00" * 8

def _craft_dotnet_bf() -> bytes:
    # Minimal BF header (record type 0) + BinaryLibrary with a gadget-looking name
    # SerializedStreamHeader: 00 | rootId=1 | headerId=-1 | major=1 | minor=0
    hdr = b"\x00" + struct.pack("<iiii", 1, -1, 1, 0)
    # BinaryLibrary (12): libraryId=1, name="System.Windows.Data.ObjectDataProvider"
    name = b"System.Windows.Data.ObjectDataProvider"
    # 7-bit length
    lib = b"\x0c" + struct.pack("<i", 1) + bytes([len(name)]) + name
    # MessageEnd
    return hdr + lib + b"\x0b"

def _write_vuln_tree(root: Path) -> List[str]:
    files = {
        "app/views.py": (
            "import pickle, yaml, jsonpickle\n"
            "def load_session(blob):\n    return pickle.loads(blob)\n"
            "def load_cfg(path):\n    return yaml.load(open(path))\n"
            "def revive(s):\n    return jsonpickle.decode(s)\n"
        ),
        "app/safe.py": "import yaml\ndef load_cfg(p):\n    return yaml.safe_load(open(p))\n",
        "src/Main.java": (
            "import java.io.*;\nimport com.thoughtworks.xstream.XStream;\n"
            "import org.yaml.snakeyaml.Yaml;\n"
            "class Main {\n"
            "  Object bad(InputStream in) throws Exception {\n"
            "    return new ObjectInputStream(in).readObject();\n  }\n"
            "  Object xs(String xml) { return new XStream().fromXML(xml); }\n"
            "  Object y(String s) { return new Yaml().load(s); }\n}\n"
        ),
        "public/index.php": (
            "<?php\n$obj = unserialize($_COOKIE[\"sess\"]);\n"
            "$ok = unserialize($data, [\"allowed_classes\" => false]);\n"
        ),
        "WebApp/Controllers/HomeController.cs": (
            "using System.Runtime.Serialization.Formatters.Binary;\n"
            "using Newtonsoft.Json;\nclass HomeController {\n"
            "  object Load(Stream s) { return new BinaryFormatter().Deserialize(s); }\n"
            "  object Json(string b) {\n"
            "    var ss = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };\n"
            "    return JsonConvert.DeserializeObject(b, ss); }\n}\n"
        ),
        "WebApp/web.config": (
            "<?xml version=\"1.0\"?>\n<configuration><system.web>\n"
            "  <pages enableViewStateMac=\"false\" />\n"
            "  <machineKey validationKey=\"0123456789ABCDEF0123456789ABCDEF\"\n"
            "              decryptionKey=\"0123456789ABCDEF\" />\n"
            "</system.web></configuration>\n"
        ),
        "app/models.rb": (
            "class Session\n  def self.restore(blob); Marshal.load(blob); end\n"
            "  def self.cfg(s); YAML.load(s); end\nend\n"
        ),
        "server/handler.js": (
            "const serialize = require('node-serialize');\n"
            "function revive(str) { return serialize.unserialize(str); }\n"
        ),
        "config/payload.yml": "exploit: !!python/object/apply:os.system [\"id\"]\n",
    }
    written = []
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        written.append(str(p))
    return written

def run_demo(keep: bool = False) -> List[Dict[str, Any]]:
    """Synthesize blobs + vuln tree, analyze, print, clean up. Returns reports."""
    print_header("OSerial Self-Test Demo")
    hint("All blobs are synthetic. Nothing is deserialized or executed.")
    print()
    reports: List[Dict[str, Any]] = []
    blobs = [
        ("demo-pickle-p0.pkl", _craft_pickle(), "pickle"),
        ("demo-pickle-p2.pkl", _craft_pickle_proto2(), "pickle"),
        ("demo-java.ser", _craft_java(), "java"),
        ("demo-php.ser", _craft_php(), "php"),
        ("demo-ruby.msh", _craft_ruby(), "ruby"),
        ("demo-unsafe.yml", _craft_yaml(), "yaml"),
        ("demo-node.json", _craft_node(), "node"),
        ("demo-viewstate.bin", _craft_viewstate(), "viewstate"),
        ("demo-dotnet.bf", _craft_dotnet_bf(), "dotnet-bf"),
    ]

    tmp = Path(tempfile.mkdtemp(prefix="oserial-demo-"))
    blob_dir = tmp / "blobs"
    src_dir = tmp / "vuln-src"
    blob_dir.mkdir()
    try:
        section("Synthetic blobs")
        for name, data, hint_fmt in blobs:
            path = blob_dir / name
            path.write_bytes(data)
            # Also exercise layer unwrap: write a base64-wrapped copy for the first pickle
            rep = analyze_blob(data, label=name, fmt_hint="auto")
            reports.append(rep)
            g = rep["grade"]
            top = [f for f in rep["findings"] if f["severity"] in ("critical", "high")]
            print("    format=" + color(rep["format"], C.CYAN)
                  + " grade=" + color(g["grade"], grade_color(g["grade"]))
                  + "  critical/high=" + str(len(top)))
            for f in top[:3]:
                print(f"      • {sev_label(f['severity'])} {f['title']}")

        # Base64-wrapped pickle to exercise layer decoder
        section("Layer unwrap (base64 → pickle)")
        wrapped = base64.b64encode(_craft_pickle())
        rep = analyze_blob(wrapped, label="b64-pickle", fmt_hint="auto")
        reports.append(rep)
        ok("Detected format " + rep["format"] + " via layers "
           + " → ".join(l["layer"] for l in rep["layers"]))

        section("Vulnerable source tree")
        written = _write_vuln_tree(src_dir)
        info("Wrote " + str(len(written)) + " files under " + str(src_dir))
        with Spinner("scanning"):
            scan = scan_tree(str(src_dir))
        reports.append(scan)
        render_scan_report(scan, verbose=False)

        section("Demo summary")
        crit = sum(1 for r in reports for f in r["findings"] if f["severity"] == "critical")
        high = sum(1 for r in reports for f in r["findings"] if f["severity"] == "high")
        ok("Demo complete — critical=" + str(crit) + " high=" + str(high)
           + " reports=" + str(len(reports)))
    finally:
        if keep:
            warn("Keeping demo files at " + str(tmp))
        else:
            shutil.rmtree(tmp, ignore_errors=True)
            info("Cleaned up " + str(tmp))
    return reports
