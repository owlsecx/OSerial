# OSerial — Insecure Deserialization Auditor
# Offline static auditor for serialized blobs and source-code sinks across Java,
# Python pickle, PHP, .NET / ViewState, Ruby Marshal, YAML, JSON-poly and
# node-serialize. Unwraps base64/hex/url/gzip/zlib layers with format
# autodetection, detects gadget chains (ysoserial / phpggc / ysoserial.net /
# RubyGems), and scans Python/Java/PHP/C#/Ruby/JS source for dangerous
# deserialization sinks. Grades A+…F with CWE-502 + MITRE tags and exports
# TXT/MD/JSON/CSV/SARIF/HTML. OSerial NEVER deserializes untrusted data — all analysis
# is byte-/opcode-level static parsing (pickle via pickletools.genops, never
# pickle.loads). Interactive menu plus a non-interactive CLI with --demo self-test.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
