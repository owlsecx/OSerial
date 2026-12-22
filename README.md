<h1 align="center">🦉 OSerial</h1>

<p align="center"><b>Insecure Deserialization Auditor</b><br/>
Java · Pickle · PHP · .NET · ViewState · Ruby · YAML · Node · Layer Decoder · Source Sinks · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-Audit-0a0a0a?style=flat-square&labelColor=b30000" alt="Category Audit"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** OSerial **never deserializes** untrusted data — it
> does not call `pickle.loads`, `yaml.load`, `unserialize`, `Marshal.load` or any
> formatter. All analysis is byte-level / opcode-level static parsing. Use only on
> data and code you are authorised to assess.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard library only — no dependencies.

OSerial is an **offline, static** auditor for insecure deserialization. It
inspects serialized **blobs** — Java object streams, Python **pickle** (opcode
disassembly via `pickletools.genops`, never `pickle.loads`), PHP `serialize()`,
.NET `BinaryFormatter` / `SoapFormatter` / **ViewState**, Ruby **Marshal**, YAML,
JSON-poly and node-serialize — after **unwrapping layers** (base64 / hex / url /
gzip / zlib) with format autodetection. It detects **gadget chains** (ysoserial,
phpggc, ysoserial.net, RubyGems), and scans **source code** for dangerous
deserialization **sinks** across Python, Java, PHP, C#, Ruby, JS/TS and Go.
Findings are graded **A+…F** with **CWE-502** and **MITRE** tags and export to
**TXT / MD / JSON / CSV / SARIF**.

## 💭 Why I built this

Deserialization bugs are catastrophic (RCE) yet awkward to triage: the payload is
usually wrapped in base64 or gzip, and the only "safe" way to look is to *not*
run it. Most tools either deserialize to inspect (dangerous) or only grep source.
I wanted one tool that statically unwraps and parses a blob down to opcodes,
recognises the known gadget chains, *and* scans the surrounding source for the
sinks that would load it — without ever handing untrusted bytes to a formatter.

## ✨ Features

- **Blob inspector** — Java / Pickle / PHP / .NET / ViewState / Ruby / YAML / JSON-poly / node-serialize
- **Layer unwrapper** — base64 / hex / url / gzip / zlib with format autodetection
- **Gadget-chain detection** — ysoserial · phpggc · ysoserial.net · RubyGems
- **Source-code sink scanner** — Python / Java / PHP / C# / Ruby / JS·TS / Go
- Pickle **opcode disassembly** via `pickletools.genops` — never `pickle.loads`
- Grades **A+…F**, **CWE-502** + MITRE tags; export **TXT / MD / JSON / CSV / SARIF**
- `--fail-on` CI gate, `--demo` self-test; interactive menu and CLI
- **Never** deserializes untrusted data — byte/opcode-level static parsing only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSerial.git
cd OSerial
pip install .        # stdlib only, no dependencies
# or: python3 -m oserial
```

## 🚀 Usage

```bash
OSerial                                   # interactive menu
OSerial --blob payload.bin                # inspect a serialized blob file
OSerial --data <base64>                   # inspect a base64 blob
OSerial --hex <hex>                       # inspect a hex blob
OSerial --scan ./src --format sarif -o oserial.sarif
OSerial --blob payload.bin --show-opcodes # include pickle opcode listing
OSerial --list-rules --format md
OSerial --demo                            # synthetic self-test
```

## 🗂️ Project layout

A Python package (`oserial/`): `identity_constants`, `colour_design_system`,
`ui_primitives`, `config`, `finding_model`, `knowledge_base`, `byte_helpers`,
`layer_decoder`, `format_detection`, the format parsers (`java_parser`,
`pickle_parser`, `php_parser`, `dotnet_parser`, `ruby_parser`, `poly_analyzers`),
`blob_orchestrator`, `source_sink_scanner`, `grading`, `renderers`, `exports`,
`demo_selftest`, `save_clipboard`, `interactive_modules`, `menu`,
`cli_non_interactive` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSerial/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
