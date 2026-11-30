"""Structured (JSON) logging for the agent, with mandatory secret redaction.

Every component logs through `get_logger(__name__)`. `setup_logging()` installs a
JSON formatter on the root logger (call once at each entrypoint: orchestrator, API,
each agent CLI). The formatter redacts secrets from BOTH the message and any extra
fields, so a log line can never carry the Anthropic key, a passphrase, or a token -
this is a hard requirement (PRODUCTION_HARDENING Stage A item 2).

Usage:
    from logging_setup import setup_logging, get_logger, log_event
    setup_logging()
    log = get_logger(__name__)
    log_event(log, "tool_run", run_id=5, tool="accesschk_directory", exit_code=0)
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from datetime import datetime, timezone

# Patterns whose matches are replaced wholesale. Covers API keys/tokens and any
# value of a secret-named field we might log by mistake.
_SECRET_PATTERNS = [
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}"),          # Anthropic key
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),            # generic key form
    re.compile(r"(?i)(api[_-]?key|auth[_-]?token|password|passphrase|secret)"
               r"(['\"]?\s*[:=]\s*['\"]?)([^\s'\"]{4,})"),
]
_SECRET_KEY_NAMES = ("api_key", "apikey", "anthropic_api_key", "anthropic_auth_token",
                     "auth_token", "token", "password", "passphrase", "secret", "key")
REDACTED = "***REDACTED***"


def redact(text: str) -> str:
    """Remove secrets from a string. Also masks the live key value if present."""
    if not text:
        return text
    out = text
    for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        val = os.environ.get(var)
        if val and len(val) >= 6:
            out = out.replace(val, REDACTED)
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 3:
            out = pat.sub(lambda m: m.group(1) + m.group(2) + REDACTED, out)
        else:
            out = pat.sub(REDACTED, out)
    return out


def _redact_value(key: str, value):
    if any(name in key.lower() for name in _SECRET_KEY_NAMES):
        return REDACTED
    if isinstance(value, str):
        return redact(value)
    return value


_RESERVED = set(logging.makeLogRecord({}).__dict__) | {"message", "asctime", "taskName"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact(record.getMessage()),
        }
        for key, value in record.__dict__.items():
            if key not in _RESERVED and not key.startswith("_"):
                payload[key] = _redact_value(key, value)
        if record.exc_info:
            payload["exc"] = redact(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def setup_logging(level: int | str | None = None) -> None:
    """Install the JSON formatter on the root logger. Idempotent."""
    level = level or os.environ.get("VAPT_LOG_LEVEL", "INFO")
    root = logging.getLogger()
    root.setLevel(level)
    for h in list(root.handlers):
        root.removeHandler(h)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter())
    root.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)


def log_event(logger: logging.Logger, event: str, level: int = logging.INFO, **fields) -> None:
    """Emit one structured event. Secret-named fields are redacted by the formatter."""
    logger.log(level, event, extra={"event": event, **fields})
