"""Redacting log filter and logging setup for the web apps.

The BFF holds every signed-in user's controller token, so a token must never reach a
log record. Nothing here logs headers, bodies or cookies; the filter is a second line
of defence that rewrites any controller session token (`udcs_s_…`), enrollment secret
(`udcs_e_…`), node token (`udcs_n_…`), `Bearer …` credential, `__Host-<name>=<value>`
cookie value, or the value of a `Cookie:` / `Set-Cookie:` / `Authorization:` header
(any case, also in `'cookie': '…'` mapping form) that slipped into a message, its
arguments, an exception or a stack trace.

A `logging.Filter` attached to a *logger* only sees records created on that exact
logger, not ones propagated from children, so `get_logger()` attaches the filter to
every logger this package creates, and `configure_web_logging()` attaches it to the
root handlers so that third-party records (uvicorn, httpx) are covered in production.
"""

from __future__ import annotations

import logging
import re
import traceback
from pathlib import Path

from udcs_shared.logs import configure_logging

REDACTED = "[redacted]"
_SECRET = re.compile(r"udcs_[sen]_[A-Za-z0-9_\-]+|(?i:bearer)\s+[A-Za-z0-9._~+/=\-]+")
# `__Host-udcs_portal=<sid>`: keep the name, drop the value.
_HOST_COOKIE = re.compile(r"(__Host-[A-Za-z0-9_\-]+=)[^;,\s'\"]+")
# A Cookie / Set-Cookie / Authorization header value: `Name: value` or `name=value` to
# the end of the line, or the quoted value in a mapping repr (`'cookie': 'value'`).
_HEADER_QUOTED = re.compile(
    r"""(?i)(['"](?:set-)?(?:cookie|authorization)['"]\s*:\s*)(['"])(?:(?!\2).)*\2"""
)
_HEADER_LINE = re.compile(r"(?i)(\b(?:cookie|authorization)\s*[:=]\s*)[^\r\n]+")


def redact(text: str) -> str:
    text = _SECRET.sub(REDACTED, text)
    text = _HOST_COOKIE.sub(lambda m: m.group(1) + REDACTED, text)
    text = _HEADER_QUOTED.sub(lambda m: m.group(1) + m.group(2) + REDACTED + m.group(2), text)
    return _HEADER_LINE.sub(lambda m: m.group(1) + REDACTED, text)


class RedactingFilter(logging.Filter):
    """Rewrites the record in place, so every later handler sees the redacted text."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except (TypeError, ValueError, KeyError):  # bad format string: keep the record
            message = f"{record.msg!s} [unformattable arguments]"
        record.msg = redact(message)
        record.args = None
        if record.exc_info:
            text = record.exc_text or "".join(traceback.format_exception(*record.exc_info))
            # Keep the redacted traceback in exc_text (the text formatter prints it) and
            # in `exc` (the JSON formatter prints extras); drop the live exception so no
            # formatter re-renders the unredacted original.
            record.exc_text = redact(text.rstrip("\n"))
            record.exc = record.exc_text
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redact(record.stack_info)
        for key, value in list(vars(record).items()):
            if key not in _PLAIN and isinstance(value, str):
                setattr(record, key, redact(value))
        return True


_PLAIN = frozenset({"msg", "name", "levelname", "pathname", "filename", "module", "funcName"})
_FILTER = RedactingFilter()


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not any(isinstance(f, RedactingFilter) for f in logger.filters):
        logger.addFilter(_FILTER)
    return logger


def configure_web_logging(
    *, json_output: bool, level: str = "INFO", log_file: Path | None = None
) -> None:
    """Process-wide logging for `serve()` (stderr) or a Windows service (`log_file`):
    JSON lines by default, redacted."""
    configure_logging(level, json_output=json_output, log_file=log_file)
    for handler in logging.getLogger().handlers:
        handler.addFilter(_FILTER)
