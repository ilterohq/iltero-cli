"""Logging setup for the Iltero CLI.

Two goals:

1. Route ``iltero.*`` logger output to stderr when ``--debug`` is on.
2. Prevent credential/URL leaks through transitive loggers:

   - ``httpx`` / ``httpcore`` are pinned to ``WARNING`` even under ``--debug``.
     They would otherwise log the full ``Authorization`` header of a request
     for an identity token or a run token, and the answer that carries one.
   - A ``SensitiveValueFilter`` scrubs any known-sensitive env var values
     from records before they reach a handler, as defense-in-depth for
     accidental ``logger.debug(token)``-style leaks.

Every line the handler writes is also passed through the cleaning function
the caller gives, the same one error messages get. It flattens the message
onto one line and disarms what a CI system would read as a command.
"""

from __future__ import annotations

import base64
import logging
import os
import urllib.parse
from collections.abc import Callable
from typing import Any

# Env vars whose *values* must never appear in logs. The filter below
# substring-matches record messages against the live values of these names.
#
# ``ILTERO_ID_TOKEN`` is a job's identity token, when the CLI cannot ask the CI
# system for one. It is read from the environment only, never persisted, and
# registered here before any module logs.
#
# The CI-provider names are defence in depth: the CLI never reads them, but a
# co-tenant job's leftover or the runner's own credential is in the same env,
# and a transitive logger that prints the environment would print them.
_SENSITIVE_ENV_VARS: tuple[str, ...] = (
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ILTERO_TOKEN",
    "ILTERO_ID_TOKEN",
    "GITHUB_TOKEN",
    "CI_JOB_TOKEN",
    "CI_JOB_JWT",
    "CI_JOB_JWT_V2",
    "SYSTEM_ACCESSTOKEN",
    "CIRCLE_OIDC_TOKEN",
    "CIRCLE_OIDC_TOKEN_V2",
)

# Minimum length gate on redaction inputs: prevents trivial 1-2 char values
# (unlikely for tokens but possible for misconfigured envs) from turning every
# single-character record into "[REDACTED]".
_MIN_REDACTABLE_LEN = 8

_REDACTED = "[REDACTED]"

# Noisy / credential-bearing third-party loggers. ``httpx`` pulls in
# ``h11``/``hpack`` as *separate* top-level loggers (not children of ``httpx``),
# so the hierarchical level inheritance doesn't cover them — pin explicitly.
# ``http.client`` and ``urllib3`` cover the stdlib path and any transitive
# dependency that still uses urllib3.
_PINNED_LOGGERS: tuple[str, ...] = (
    "httpx",
    "httpcore",
    "urllib3",
    "h11",
    "hpack",
    "http.client",
)


class SensitiveValueFilter(logging.Filter):
    """Redact known-sensitive env var values from log records.

    Snapshots the env at filter construction time; CLI processes are
    short-lived enough that re-reading on every record would add cost without
    benefit. Instantiate after env vars are set (e.g., after shell init).
    """

    def __init__(self) -> None:
        super().__init__()
        self._redactions: list[str] = []
        for name in _SENSITIVE_ENV_VARS:
            self.add_value(os.environ.get(name) or "")

    def add_value(self, value: str) -> None:
        """Register a secret for redaction, in its raw and common encoded forms.

        Call this after minting a token (e.g., from a run-token exchange) so
        subsequent accidental logging of that value is scrubbed. A value that
        reaches a log line inside a URL or a JSON body is often percent- or
        base64-encoded, so those forms are registered alongside the raw one.
        """
        if not value or len(value) < _MIN_REDACTABLE_LEN:
            return
        forms = (
            value,
            urllib.parse.quote(value, safe=""),
            base64.b64encode(value.encode()).decode(),
        )
        for form in forms:
            if form not in self._redactions:
                self._redactions.append(form)
        # Longest first, so a value that is a prefix of another never leaves
        # the longer value's tail behind after its own replacement.
        self._redactions.sort(key=len, reverse=True)

    def redact(self, text: str) -> str:
        """Apply all registered redactions to ``text`` and return the result."""
        if not self._redactions or not text:
            return text
        for value in self._redactions:
            if value in text:
                text = text.replace(value, _REDACTED)
        return text

    def scrub(self, record: logging.LogRecord) -> None:
        """Redact ``record`` in place: message, args and exception text.

        Runs from the record factory (every logger, every handler) and from
        the handler filter. ``getMessage`` is wrapped because a malformed call
        (``logger.info("%s %s", one)``) would otherwise raise out of the
        logging call into the command, collapsing a deliberate exit code into a
        traceback; the fallback renders what it can and redacts that.
        """
        if not self._redactions:
            return
        try:
            original_msg = record.getMessage()
        except Exception:
            original_msg = " ".join([str(record.msg), *(str(arg) for arg in record.args or ())])
            record.msg, record.args = self.redact(original_msg), ()
        else:
            redacted_msg = self.redact(original_msg)
            if redacted_msg != original_msg:
                record.msg, record.args = redacted_msg, ()

        # ``logger.exception(...)`` and ``record.exc_info`` inject the
        # formatted traceback AFTER filters run (inside ``Formatter.format``).
        # Pre-format and scrub into ``exc_text`` so the formatter picks up the
        # scrubbed version. This is the vector where response bodies carrying
        # tokens typically surface (e.g., an httpx response raised as an
        # exception whose ``args`` include the token-bearing body).
        if record.exc_info:
            if not record.exc_text:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
            record.exc_text = self.redact(record.exc_text)
        elif record.exc_text:
            record.exc_text = self.redact(record.exc_text)

    def filter(self, record: logging.LogRecord) -> bool:
        self.scrub(record)
        return True


# How each log line starts: when, which logger, and how serious.
_LOG_FORMAT = "%(asctime)s %(name)s %(levelname)s %(message)s"

# Module-level singleton so callers (e.g., the run-token exchange) can
# register newly-minted tokens for redaction via ``get_sensitive_filter()``.
_filter_singleton: SensitiveValueFilter | None = None

# The record factory in place before ``configure_logging`` wrapped it; ``None``
# while unwrapped. Restored by ``reset_for_tests``.
_base_record_factory: Callable[..., logging.LogRecord] | None = None


def get_sensitive_filter() -> SensitiveValueFilter:
    """Return the process-wide redaction filter, creating it on first use."""
    global _filter_singleton
    if _filter_singleton is None:
        _filter_singleton = SensitiveValueFilter()
    return _filter_singleton


class CleanFormatter(logging.Formatter):
    """A formatter whose output has passed through ``clean``.

    ``clean`` takes a whole text, so a secret that spans lines is hidden whole, and gives back its lines. The message
    is joined back onto one line. A traceback keeps its lines.
    """

    def __init__(self, clean: Callable[[str], list[str]]) -> None:
        super().__init__(_LOG_FORMAT)
        self._clean = clean

    def format(self, record: logging.LogRecord) -> str:
        record.message = record.getMessage()
        record.asctime = self.formatTime(record, self.datefmt)
        lines = [" ".join(self._clean(self.formatMessage(record)))]
        if record.exc_info and not record.exc_text:
            record.exc_text = self.formatException(record.exc_info)
        for detail in (record.exc_text, self.formatStack(record.stack_info) if record.stack_info else None):
            if detail:
                lines.extend(self._clean(detail))
        return "\n".join(lines)


def configure_logging(debug: bool, clean: Callable[[str], list[str]]) -> None:
    """Configure the ``iltero`` logger tree.

    Idempotent: repeat calls (e.g., in tests) do not stack handlers.

    Args:
        debug: If True, route ``iltero.*`` records to stderr at DEBUG level;
            otherwise at INFO. ``httpx`` / ``httpcore`` / ``urllib3`` are
            pinned at WARNING regardless.
        clean: The function every written text passes through, such as the
            one that cleans error messages. It gives back the text's lines.
    """
    level = logging.DEBUG if debug else logging.INFO
    iltero_logger = logging.getLogger("iltero")
    iltero_logger.setLevel(level)

    sensitive_filter = get_sensitive_filter()

    existing: logging.Handler | None = next(
        (h for h in iltero_logger.handlers if getattr(h, "_iltero_handler", False)),
        None,
    )
    if existing is None:
        new_handler = logging.StreamHandler()
        new_handler.setLevel(level)
        new_handler.setFormatter(CleanFormatter(clean))
        new_handler.addFilter(sensitive_filter)
        new_handler._iltero_handler = True  # type: ignore[attr-defined]
        iltero_logger.addHandler(new_handler)
        iltero_logger.propagate = False
    else:
        existing.setLevel(level)

    for name in _PINNED_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)

    # Defence in depth for records that never pass our handler: a pinned
    # third-party logger emitting at WARNING, or any logger propagating to a
    # root handler. A filter on the root *logger* would not see those
    # (logger-level filters are not consulted for propagated records), so the
    # scrub is applied where every record is born — the record factory.
    global _base_record_factory
    if _base_record_factory is None:
        _base_record_factory = logging.getLogRecordFactory()
        logging.setLogRecordFactory(_scrubbing_record_factory)


def _scrubbing_record_factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
    """Create a record with the base factory, then redact it in place."""
    if _base_record_factory is None:
        raise RuntimeError("record factory installed without a base factory")
    record = _base_record_factory(*args, **kwargs)
    get_sensitive_filter().scrub(record)
    return record


def reset_for_tests() -> None:
    """Undo the state ``configure_logging`` applies. **Test-only.**

    ``configure_logging`` mutates module-global logger state (handlers, levels,
    ``propagate``, the record factory). Without a reset, test cases that rely
    on caplog root-propagation after an earlier test enabled
    ``configure_logging(debug=True)`` would silently fail to capture records.
    """
    global _filter_singleton, _base_record_factory
    iltero_logger = logging.getLogger("iltero")
    for handler in list(iltero_logger.handlers):
        if getattr(handler, "_iltero_handler", False):
            iltero_logger.removeHandler(handler)
    iltero_logger.setLevel(logging.WARNING)
    iltero_logger.propagate = True

    if _base_record_factory is not None:
        logging.setLogRecordFactory(_base_record_factory)
        _base_record_factory = None

    _filter_singleton = None
