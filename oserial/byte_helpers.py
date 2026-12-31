from __future__ import annotations

from typing import List
import math
import re
import struct

# ═══════════════════════════════════════════════════════════════
# Byte helpers
# ═══════════════════════════════════════════════════════════════


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent

def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return good / len(data)

def hexdump(data: bytes, length: int = 128, width: int = 16) -> str:
    lines = []
    chunk = data[:length]
    for off in range(0, len(chunk), width):
        row = chunk[off:off + width]
        hx = " ".join("%02x" % b for b in row)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append("%08x  %-*s  %s" % (off, width * 3 - 1, hx, asc))
    if len(data) > length:
        lines.append("… (" + str(len(data) - length) + " more bytes)")
    return "\n".join(lines)

def safe_text(data: bytes, limit: int = 200) -> str:
    s = data[:limit].decode("utf-8", errors="replace")
    s = "".join(ch if ch.isprintable() else "." for ch in s)
    return s + ("…" if len(data) > limit else "")

_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{4,}")

def ascii_strings(data: bytes, minimum: int = 4, limit: int = 100_000) -> List[str]:
    out: List[str] = []
    for m in _ASCII_RUN_RE.finditer(data):
        s = m.group().decode("ascii", "replace")
        if len(s) >= minimum:
            out.append(s)
        if len(out) >= limit:
            break
    return out

class Reader:
    """Bounds-checked big/little-endian byte reader that never raises on its own
    except Truncated, which callers catch."""

    class Truncated(Exception):
        pass

    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.data = data
        self.pos = pos

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def eof(self) -> bool:
        return self.pos >= len(self.data)

    def peek(self, n: int = 1) -> bytes:
        return self.data[self.pos:self.pos + n]

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise Reader.Truncated("need " + str(n) + " bytes at offset " + str(self.pos))
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self) -> int:
        return self.read(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.read(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.read(4))[0]

    def i32le(self) -> int:
        return struct.unpack("<i", self.read(4))[0]

    def i64(self) -> int:
        return struct.unpack(">q", self.read(8))[0]

    def varint7(self) -> int:
        """.NET 7-bit encoded length."""
        result = 0
        shift = 0
        for _ in range(5):
            b = self.u8()
            result |= (b & 0x7F) << shift
            if not b & 0x80:
                return result
            shift += 7
        raise Reader.Truncated("bad 7-bit int")
