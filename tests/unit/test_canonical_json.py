"""Unit tests for RFC 8785 JSON Canonicalization Scheme (JCS) compliance."""

import math
import pytest
from backend.app.core.canonical_json import canonicalize
from backend.app.core.exceptions import CanonicalSerializationError


def test_jcs_vec_01_utf16_code_unit_sorting():
    """Verify lexicographical key sorting based strictly on UTF-16 code units.

    In UTF-16 code unit order:
    'a' (0x0061) < '\U0001f600' (surrogate pair: 0xD83D 0xDE00) < '\uffff' (0xFFFF).
    In pure code point order, '\U0001f600' (0x1F600) would sort AFTER '\uffff'.
    RFC 8785 Section 3.2.3 requires UTF-16 code unit ordering, and Section 3.2.2.2
    requires emitting non-control characters as literal UTF-8.
    """
    data = {"\uffff": 1, "\U0001f600": 2, "a": 3}
    result = canonicalize(data)
    expected = '{"a":3,"\U0001f600":2,"\uffff":1}'.encode("utf-8")
    assert result == expected


def test_jcs_vec_02_whitespace_elimination():
    """Verify complete removal of whitespace outside string literals."""
    data = {"first": [1, 2, 3], "second": {"nested": "value with spaces"}}
    result = canonicalize(data)
    assert b" " not in result[: result.index(b"value with spaces")]
    assert result == b'{"first":[1,2,3],"second":{"nested":"value with spaces"}}'


def test_jcs_vec_03_no_unicode_nfc_mutation():
    """Verify RFC 8785 Section 3.2.2 compliance: JCS does NOT perform Unicode NFC/NFD normalization.

    The decomposed sequence 'e' + combining acute (U+0301) must NOT be converted
    to precomposed 'é' (U+00E9).
    """
    decomposed = "e\u0301"
    data = {"accent": decomposed}
    result = canonicalize(data)
    # Must preserve the exact decomposed 3-byte sequence (0x65, 0xCC, 0x81)
    assert result == '{"accent":"e\u0301"}'.encode("utf-8")
    assert len(result) == len(b'{"accent":"') + len(decomposed.encode("utf-8")) + len(b'"}')


def test_jcs_vec_04_number_formatting():
    """Verify IEEE 754 number formatting, including negative zero serialization."""
    # Negative zero must be serialized as 0
    assert canonicalize({"neg_zero": -0.0}) == b'{"neg_zero":0}'
    assert canonicalize({"pos_zero": 0.0}) == b'{"pos_zero":0}'
    assert canonicalize({"int": 42}) == b'{"int":42}'
    assert canonicalize({"float_int": 100.0}) == b'{"float_int":100}'
    assert canonicalize({"float": 3.14159}) == b'{"float":3.14159}'


def test_jcs_vec_05_rejection_of_invalid_numbers():
    """Verify rejection of NaN and Infinity per RFC 8785."""
    with pytest.raises(CanonicalSerializationError):
        canonicalize({"bad": float("nan")})

    with pytest.raises(CanonicalSerializationError):
        canonicalize({"bad": float("inf")})

    with pytest.raises(CanonicalSerializationError):
        canonicalize({"bad": float("-inf")})


def test_jcs_vec_06_control_character_escaping():
    """Verify escaping of control characters < 0x20 and special characters."""
    data = {"ctrl": "line1\nline2\ttab\rreturn\bback\ffeed\u0000null\"quote\\backslash"}
    result = canonicalize(data)
    expected = b'{"ctrl":"line1\\nline2\\ttab\\rreturn\\bback\\ffeed\\u0000null\\"quote\\\\backslash"}'
    assert result == expected


def test_jcs_vec_07_literal_utf8_emission():
    """Verify non-control Unicode characters are emitted as literal UTF-8, not \\uXXXX."""
    data = {"japanese": "日本語", "greek": "Ελληνικά", "emoji": "🛡️"}
    result = canonicalize(data)
    decoded = result.decode("utf-8")
    assert "日本語" in decoded
    assert "Ελληνικά" in decoded
    assert "\\u" not in decoded


def test_jcs_vec_08_rfc8785_exponent_and_ecmascript_rules():
    """Verify RFC 8785 Section 3.2.2.3 (ECMAScript NumberToString) edge cases."""
    assert canonicalize({"n": 1e-7}) == b'{"n":1e-7}'
    assert canonicalize({"n": 1e-6}) == b'{"n":0.000001}'
    assert canonicalize({"n": 1e-5}) == b'{"n":0.00001}'
    assert canonicalize({"n": 1e20}) == b'{"n":100000000000000000000}'
    assert canonicalize({"n": 1e21}) == b'{"n":1e+21}'
    assert canonicalize({"n": 4.5e21}) == b'{"n":4.5e+21}'
    assert canonicalize({"n": 5e-324}) == b'{"n":5e-324}'
    assert canonicalize({"n": 333333333.3333333}) == b'{"n":333333333.3333333}'
