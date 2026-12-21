from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import base64
import binascii
import gzip
import io
import re
import urllib.parse
import zlib

from .config import CONFIG
from .format_detection import detect_format

# ═══════════════════════════════════════════════════════════════
# Layer decoder — base64 / hex / url / gzip / zlib
# ═══════════════════════════════════════════════════════════════


_B64_RE    = re.compile(rb"^[A-Za-z0-9+/=\s]+$")
_B64URL_RE = re.compile(rb"^[A-Za-z0-9_\-=\s]+$")
_HEX_RE    = re.compile(rb"^(?:0x)?[0-9a-fA-F\s:]+$")
_URLENC_RE = re.compile(rb"%[0-9a-fA-F]{2}")

def _try_b64(data: bytes) -> Optional[Tuple[str, bytes]]:
    s = data.strip()
    if len(s) < 8:
        return None
    compact = re.sub(rb"\s+", b"", s)
    if _B64_RE.match(s) and not _HEX_RE.match(s):
        pad = compact + b"=" * (-len(compact) % 4)
        try:
            out = base64.b64decode(pad, validate=True)
            if out:
                return ("base64", out)
        except (binascii.Error, ValueError):
            pass
    if _B64URL_RE.match(s) and (b"-" in compact or b"_" in compact):
        pad = compact + b"=" * (-len(compact) % 4)
        try:
            out = base64.urlsafe_b64decode(pad)
            if out:
                return ("base64url", out)
        except (binascii.Error, ValueError):
            pass
    return None

def _try_hex(data: bytes) -> Optional[Tuple[str, bytes]]:
    s = data.strip()
    if len(s) < 8 or not _HEX_RE.match(s):
        return None
    compact = re.sub(rb"[\s:]+", b"", s)
    if compact[:2].lower() == b"0x":
        compact = compact[2:]
    if len(compact) % 2:
        return None
    try:
        return ("hex", binascii.unhexlify(compact))
    except (binascii.Error, ValueError):
        return None

def _try_url(data: bytes) -> Optional[Tuple[str, bytes]]:
    if len(_URLENC_RE.findall(data)) < 2:
        return None
    try:
        out = urllib.parse.unquote_to_bytes(data.strip().decode("latin-1"))
        if out != data:
            return ("urlencode", out)
    except (UnicodeDecodeError, ValueError):
        return None
    return None

def _try_gzip(data: bytes, limit: int) -> Optional[Tuple[str, bytes]]:
    if data[:2] != b"\x1f\x8b":
        return None
    try:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = d.decompress(data, limit)
        return ("gzip", out)
    except zlib.error:
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
                return ("gzip", g.read(limit))
        except (OSError, EOFError):
            return None

def _try_zlib(data: bytes, limit: int) -> Optional[Tuple[str, bytes]]:
    if len(data) < 3 or data[0] != 0x78 or data[1] not in (0x01, 0x5E, 0x9C, 0xDA):
        return None
    try:
        d = zlib.decompressobj()
        return ("zlib", d.decompress(data, limit))
    except zlib.error:
        return None

def unwrap_layers(data: bytes, max_layers: Optional[int] = None,
                  limit: Optional[int] = None) -> Tuple[bytes, List[Dict[str, Any]]]:
    """Peel encoding/compression layers until a known serialization magic appears."""
    max_layers = max_layers if max_layers is not None else int(CONFIG.get("max_layers", 8))
    limit = limit or int(CONFIG.get("max_blob_mb", 16)) * 1024 * 1024
    layers: List[Dict[str, Any]] = []
    cur = data
    for _ in range(max(0, max_layers)):
        if detect_format(cur, shallow=True) not in ("unknown", "text"):
            break
        step = (_try_gzip(cur, limit) or _try_zlib(cur, limit) or _try_url(cur)
                or _try_hex(cur) or _try_b64(cur))
        if not step:
            break
        name, out = step
        if not out or out == cur:
            break
        layers.append({"layer": name, "in_size": len(cur), "out_size": len(out)})
        cur = out[:limit]
    return cur, layers
