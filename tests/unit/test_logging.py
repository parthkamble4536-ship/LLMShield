"""Unit tests for structured JSON logging and redaction."""

import json
import logging
from backend.app.core.logging import JSONFormatter, setup_logging


def test_json_formatter_structure():
    formatter = JSONFormatter()
    record = logging.LogRecord(
        name="test_logger",
        level=logging.INFO,
        pathname="test.py",
        lineno=10,
        msg="Test event occurred",
        args=(),
        exc_info=None,
    )
    formatted = formatter.format(record)
    parsed = json.loads(formatted)

    assert parsed["level"] == "INFO"
    assert parsed["logger"] == "test_logger"
    assert parsed["message"] == "Test event occurred"
    assert "timestamp" in parsed
    assert parsed["line"] == 10


def test_json_formatter_redaction():
    formatter = JSONFormatter()
    record = logging.LogRecord(
        name="test_logger",
        level=logging.INFO,
        pathname="test.py",
        lineno=20,
        msg="User login attempt",
        args=(),
        exc_info=None,
    )
    record.extra = {
        "username": "alice",
        "password": "SuperSecretPassword123!",
        "api_key": "live_key_xyz123",
        "safe_id": 42,
    }
    formatted = formatter.format(record)
    parsed = json.loads(formatted)

    assert parsed["username"] == "alice"
    assert parsed["password"] == "[REDACTED]"
    assert parsed["api_key"] == "[REDACTED]"
    assert parsed["safe_id"] == 42


def test_setup_logging_singleton():
    l1 = setup_logging("DEBUG")
    l2 = setup_logging("DEBUG")
    assert l1 is l2
    assert l1.level == logging.DEBUG
