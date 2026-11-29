"""Structured logging foundation tests."""

import json
import logging

from app.core.logging import JsonFormatter


def test_json_formatter_emits_only_standard_log_fields() -> None:
    record = logging.LogRecord(
        name="cloudsentinel.test",
        level=logging.INFO,
        pathname="test_logging.py",
        lineno=1,
        msg="Application started",
        args=(),
        exc_info=None,
    )

    payload = json.loads(JsonFormatter().format(record))

    assert payload["level"] == "INFO"
    assert payload["logger"] == "cloudsentinel.test"
    assert payload["message"] == "Application started"
    assert set(payload) == {"timestamp", "level", "logger", "message"}
