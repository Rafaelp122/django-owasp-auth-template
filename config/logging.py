from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from contextvars import ContextVar, Token
from datetime import UTC, datetime
from typing import Any

REDACTED_VALUE = "[REDACTED]"

_SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "token",
    "secret",
    "cookie",
    "authorization",
    "csrf",
    "sessionid",
)

_STANDARD_LOG_RECORD_ATTRS = frozenset(
    logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys()
) | {"message", "asctime"}

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_FACTORY_STATE = {"installed": False}

request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)


def install_request_id_log_record_factory() -> None:
    """Capture active request_id on LogRecords at emission time (idempotent)."""
    if _FACTORY_STATE["installed"]:
        return
    previous_factory = logging.getLogRecordFactory()

    def _record_factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = previous_factory(*args, **kwargs)
        if not hasattr(record, "request_id"):
            record.request_id = get_request_id()
        return record

    logging.setLogRecordFactory(_record_factory)
    _FACTORY_STATE["installed"] = True


def get_request_id() -> str | None:
    """Return the active correlation request_id from ContextVar, if bound."""
    return request_id_var.get()


def bind_request_id(request_id: str | None) -> Token[str | None]:
    """Bind request_id into the current execution context."""
    return request_id_var.set(request_id)


def reset_request_id(token: Token[str | None]) -> None:
    """Restore the previous request_id ContextVar state."""
    request_id_var.reset(token)


def normalize_request_id(raw: str | None) -> str | None:
    """Accept safe ASCII request IDs from upstream headers; reject malformed values."""
    if raw is None:
        return None
    candidate = raw.strip()
    if _REQUEST_ID_PATTERN.fullmatch(candidate):
        return candidate
    return None


def is_sensitive_key(key: str) -> bool:
    """Return True when a structured log key matches a secret/credential fragment."""
    lowered = key.lower()
    return any(fragment in lowered for fragment in _SENSITIVE_KEY_FRAGMENTS)


def sanitize_log_value(value: Any) -> Any:
    """Recursively redact sensitive mapping keys and coerce values for JSON output."""
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for raw_key, item in value.items():
            key_str = str(raw_key)
            sanitized[key_str] = (
                REDACTED_VALUE if is_sensitive_key(key_str) else sanitize_log_value(item)
            )
        return sanitized
    if isinstance(value, list | tuple):
        return [sanitize_log_value(item) for item in value]
    if isinstance(value, str | int | float | bool) or value is None:
        return value
    return str(value)


class JsonFormatter(logging.Formatter):
    """Format stdlib LogRecord instances as single-line structured JSON with redaction."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        install_request_id_log_record_factory()

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created, tz=UTC).isoformat()
        record_request_id = getattr(record, "request_id", None)
        payload: dict[str, Any] = {
            "timestamp": timestamp,
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": record_request_id if record_request_id is not None else get_request_id(),
        }

        for key, value in record.__dict__.items():
            if key in _STANDARD_LOG_RECORD_ATTRS or key == "request_id" or key.startswith("_"):
                continue
            payload[key] = REDACTED_VALUE if is_sensitive_key(key) else sanitize_log_value(value)

        if record.exc_info and record.exc_info[0] is not None:
            payload.setdefault("error_type", record.exc_info[0].__name__)
            payload["traceback"] = self.formatException(record.exc_info)

        if record.stack_info:
            payload["stack_info"] = self.formatStack(record.stack_info)

        return json.dumps(payload, ensure_ascii=False)
