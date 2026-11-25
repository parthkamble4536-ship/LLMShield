"""Structured JSON logging with request correlation and secret sanitization."""

import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import sys
from datetime import datetime, timezone
from typing import Any


class JSONFormatter(logging.Formatter):
    """Custom JSON formatter producing structured log entries."""

    SENSITIVE_KEYS = {
        "password",
        "secret",
        "token",
        "api_key",
        "authorization",
        "private_key",
        "canary",
    }

    def format(self, record: logging.LogRecord) -> str:
        log_entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }

        # Include exception info if present
        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)

        # Include structured extra fields if passed
        if hasattr(record, "extra") and isinstance(record.extra, dict):
            for k, v in record.extra.items():
                if any(sens in k.lower() for sens in self.SENSITIVE_KEYS):
                    log_entry[k] = "[REDACTED]"
                else:
                    log_entry[k] = v

        return json.dumps(log_entry, default=str)


def setup_logging(level: str = "INFO", log_file: str = "") -> logging.Logger:
    """Configure root logger with structured JSON output and optional rotating file handler."""
    root_logger = logging.getLogger("llmshield")
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    # Avoid duplicate handlers on re-configuration
    if not root_logger.handlers:
        # 1. Console stream handler
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JSONFormatter())
        root_logger.addHandler(handler)

        # 2. Optional rotating file handler (10MB per file, 5 backups)
        file_path = log_file or os.environ.get("LOG_FILE", "")
        if file_path:
            p = Path(file_path).resolve()
            p.parent.mkdir(parents=True, exist_ok=True)
            file_handler = RotatingFileHandler(
                str(p),
                maxBytes=10 * 1024 * 1024,  # 10 MB
                backupCount=5,
                encoding="utf-8",
            )
            file_handler.setFormatter(JSONFormatter())
            root_logger.addHandler(file_handler)

        root_logger.propagate = False

    return root_logger


# Default logger instance
logger = setup_logging()
