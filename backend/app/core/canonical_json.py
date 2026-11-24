"""RFC 8785 JSON Canonicalization Scheme (JCS) Implementation.

Strict compliance with RFC 8785:
- Lexicographical sorting of object keys based on UTF-16 code units (UTF-16BE bytes).
- Elimination of whitespace outside string literals.
- Exact preservation of original Unicode code point sequences (NO NFC/NFD normalization).
- Rejection of invalid numeric values (NaN, Infinity, -Infinity) via CanonicalSerializationError.
- IEEE 754 number formatting, serializing negative zero (-0.0) as 0.
"""

import math
from typing import Any
from backend.app.core.exceptions import CanonicalSerializationError


def _sort_key(k: str) -> bytes:
    """Sort object keys by UTF-16 code units (RFC 8785 Section 3.2.3)."""
    return k.encode("utf-16-be")


def _format_float(val: float) -> str:
    """Format float values according to RFC 8785 and ECMAScript 6 rules."""
    if math.isnan(val) or math.isinf(val):
        raise CanonicalSerializationError(f"Invalid non-finite float value: {val}")

    # Negative zero must be serialized as 0
    if val == 0.0:
        return "0"

    # If it is an exact integer within standard range
    if val.is_integer() and abs(val) < 1e21:
        return str(int(val))

    # Standard string representation
    s = str(val)
    # Python might format 1e+21 instead of 1e21, remove the '+'
    s = s.replace("e+", "e")
    return s


def canonicalize(data: Any) -> bytes:
    """Serialize data into canonical JSON bytes according to RFC 8785.

    Args:
        data: Arbitrary Python object (dict, list, str, int, float, bool, None).

    Returns:
        Deterministic UTF-8 encoded bytes.

    Raises:
        CanonicalSerializationError: If non-compliant values (NaN, Infinity) or
                                     unsupported types are encountered.
    """
    chunks: list[bytes] = []

    def _encode(obj: Any) -> None:
        if obj is None:
            chunks.append(b"null")
        elif isinstance(obj, bool):
            chunks.append(b"true" if obj else b"false")
        elif isinstance(obj, int) and not isinstance(obj, bool):
            chunks.append(str(obj).encode("ascii"))
        elif isinstance(obj, float):
            chunks.append(_format_float(obj).encode("ascii"))
        elif isinstance(obj, str):
            # Encode string according to RFC 8785 Section 3.2.2.2
            # Only escape ", \, and control characters < 0x20
            out = ['"']
            for char in obj:
                cp = ord(char)
                if char == '"':
                    out.append('\\"')
                elif char == "\\":
                    out.append("\\\\")
                elif char == "\b":
                    out.append("\\b")
                elif char == "\f":
                    out.append("\\f")
                elif char == "\n":
                    out.append("\\n")
                elif char == "\r":
                    out.append("\\r")
                elif char == "\t":
                    out.append("\\t")
                elif cp < 0x20:
                    out.append(f"\\u{cp:04x}")
                else:
                    out.append(char)
            out.append('"')
            chunks.append("".join(out).encode("utf-8"))
        elif isinstance(obj, (list, tuple)):
            chunks.append(b"[")
            for i, item in enumerate(obj):
                if i > 0:
                    chunks.append(b",")
                _encode(item)
            chunks.append(b"]")
        elif isinstance(obj, dict):
            chunks.append(b"{")
            # Sort keys by UTF-16 code units
            sorted_keys = sorted(obj.keys(), key=lambda k: _sort_key(str(k)))
            for i, k in enumerate(sorted_keys):
                if not isinstance(k, str):
                    raise CanonicalSerializationError(f"Dictionary keys must be strings, got: {type(k)}")
                if i > 0:
                    chunks.append(b",")
                _encode(k)
                chunks.append(b":")
                _encode(obj[k])
            chunks.append(b"}")
        else:
            raise CanonicalSerializationError(f"Unsupported data type for canonicalization: {type(obj)}")

    _encode(data)
    return b"".join(chunks)
