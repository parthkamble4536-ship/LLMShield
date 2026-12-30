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
    """Format finite float values strictly per RFC 8785 Section 3.2.2.3 (ECMAScript §7.1.12.1)."""
    if math.isnan(val) or math.isinf(val):
        raise CanonicalSerializationError(f"Invalid non-finite float value: {val}")

    # Negative zero (-0.0) must serialize identically to positive zero (0)
    if val == 0.0:
        return "0"

    sign = "-" if val < 0.0 else ""
    s_repr = repr(abs(val))

    if "e" in s_repr:
        mant, exp_str = s_repr.split("e", 1)
        exp = int(exp_str)
    else:
        mant = s_repr
        exp = 0

    if "." in mant:
        int_part, frac_part = mant.split(".", 1)
        raw_digits = int_part + frac_part
        dot_pos = len(int_part)
    else:
        raw_digits = mant
        dot_pos = len(mant)

    stripped_leading = raw_digits.lstrip("0")
    lead_zeros = len(raw_digits) - len(stripped_leading)
    digits = stripped_leading.rstrip("0")
    k = len(digits)
    n = exp + dot_pos - lead_zeros

    # ECMAScript NumberToString formatting rules (RFC 8785 §3.2.2.3)
    if k <= n <= 21:
        return f"{sign}{digits}{'0' * (n - k)}"
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"

    e_val = n - 1
    exp_fmt = f"+{e_val}" if e_val > 0 else str(e_val)
    if k == 1:
        return f"{sign}{digits}e{exp_fmt}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_fmt}"


def _format_float_legacy_v1(val: float) -> str:
    """Legacy pre-fix float serializer kept strictly for verifying historical sealed ledgers."""
    if math.isnan(val) or math.isinf(val):
        raise CanonicalSerializationError(f"Invalid non-finite float value: {val}")
    if val == 0.0:
        return "0"
    if val.is_integer() and abs(val) < 1e21:
        return str(int(val))
    return str(val).replace("e+", "e")


def _encode_value(data: Any, float_formatter: Any) -> bytes:
    """Serialize Python structures to canonical UTF-8 JSON bytes using a supplied float formatter."""
    chunks: list[bytes] = []

    def _encode(obj: Any) -> None:
        if obj is None:
            chunks.append(b"null")
        elif isinstance(obj, bool):
            chunks.append(b"true" if obj else b"false")
        elif isinstance(obj, int) and not isinstance(obj, bool):
            chunks.append(str(obj).encode("ascii"))
        elif isinstance(obj, float):
            chunks.append(float_formatter(obj).encode("ascii"))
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


def canonicalize(data: Any) -> bytes:
    """Serialize data into canonical JSON bytes according to RFC 8785."""
    return _encode_value(data, _format_float)


def canonicalize_legacy_v1(data: Any) -> bytes:
    """Serialize using legacy float formatting solely to verify pre-fix forensic ledger hashes."""
    return _encode_value(data, _format_float_legacy_v1)
