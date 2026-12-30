"""Tests for logging hygiene.

Covers: mask_token(), SensitiveValueFilter redaction, configure_logging()
behavior (httpx/httpcore pinning, idempotent handler install).
"""

from __future__ import annotations

import base64
import logging
import sys
import urllib.parse
from io import StringIO
from typing import Any
from unittest.mock import patch

import pytest

from iltero.core.console import clean_log_text, mask_token
from iltero.core.logging import (
    _SENSITIVE_ENV_VARS,
    CleanFormatter,
    SensitiveValueFilter,
    configure_logging,
    get_sensitive_filter,
    reset_for_tests,
)


class TestMaskToken:
    def test_short_token_fully_masked(self) -> None:
        assert mask_token("abc") == "***"
        assert mask_token("") == "***"
        assert mask_token(None) == "***"

    def test_long_token_elided(self) -> None:
        token = "itk_p_abcdefghijklmnopqrstuvwxyz"
        masked = mask_token(token)
        assert masked.startswith("itk_p_")
        assert masked.endswith("wxyz")
        # Middle must not expose the full value
        assert "ghijklmnop" not in masked

    def test_exactly_at_threshold_masked(self) -> None:
        # Under _MIN_MASKABLE_LEN = 14
        assert mask_token("a" * 13) == "***"
        # At threshold: elided, not fully masked
        assert mask_token("a" * 14) != "***"


class TestSensitiveValueFilter:
    def test_no_env_vars_no_redaction(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for name in _SENSITIVE_ENV_VARS:
            monkeypatch.delenv(name, raising=False)
        flt = SensitiveValueFilter()
        record = logging.LogRecord("iltero", logging.INFO, __file__, 1, "no secrets here", None, None)
        assert flt.filter(record) is True
        assert record.getMessage() == "no secrets here"

    def test_redacts_iltero_token_value(self, monkeypatch: pytest.MonkeyPatch) -> None:
        secret = "itk_p_super_secret_value_0123456789"
        monkeypatch.setenv("ILTERO_TOKEN", secret)
        flt = SensitiveValueFilter()
        record = logging.LogRecord("iltero", logging.INFO, __file__, 1, f"authenticating with {secret} now", None, None)
        flt.filter(record)
        assert secret not in record.getMessage()
        assert "[REDACTED]" in record.getMessage()

    @pytest.mark.parametrize("name", ["ILTERO_ID_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"])
    def test_run_credentials_are_registered(self, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
        """A job's identity token and the runner's credential to ask for one never reach a log line."""
        secret = f"{name.lower()}_value_0123456789abcdef"
        monkeypatch.setenv(name, secret)
        flt = SensitiveValueFilter()
        record = logging.LogRecord("iltero", logging.INFO, __file__, 1, f"got {secret}", None, None)
        flt.filter(record)
        assert secret not in record.getMessage()

    def test_add_value_registers_runtime_secret(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("ILTERO_TOKEN", raising=False)
        flt = SensitiveValueFilter()
        minted = "itk_p_minted_at_runtime_xyz123"
        flt.add_value(minted)

        record = logging.LogRecord("iltero", logging.INFO, __file__, 1, f"token={minted}", None, None)
        flt.filter(record)
        assert minted not in record.getMessage()

    def test_add_value_rejects_short_strings(self) -> None:
        flt = SensitiveValueFilter()
        flt.add_value("abc")  # too short
        flt.add_value("")
        record = logging.LogRecord("iltero", logging.INFO, __file__, 1, "abc is harmless", None, None)
        flt.filter(record)
        # Short strings are not treated as secrets — literal "abc" is left alone
        assert record.getMessage() == "abc is harmless"

    def test_redacts_across_args_formatting(self, monkeypatch: pytest.MonkeyPatch) -> None:
        secret = "itk_p_secret_token_value_abc123456"
        monkeypatch.setenv("ILTERO_TOKEN", secret)
        flt = SensitiveValueFilter()
        record = logging.LogRecord("iltero", logging.INFO, __file__, 1, "header=%s", (secret,), None)
        flt.filter(record)
        assert secret not in record.getMessage()

    def test_redacts_exception_traceback_text(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """`logger.exception(...)` routes the traceback through `record.exc_text`
        / `record.exc_info`. The formatter appends that AFTER filters, so the
        filter must pre-scrub and populate exc_text itself.
        """
        # Built from parts so a secret scanner does not mistake this test value for a real one.
        secret = "itk_p_" + "secret_in_exception_args_xyz9876"
        monkeypatch.setenv("ILTERO_TOKEN", secret)
        flt = SensitiveValueFilter()

        try:
            raise RuntimeError(f"response body contained {secret}")
        except RuntimeError:
            exc_info = sys.exc_info()

        record = logging.LogRecord("iltero", logging.ERROR, __file__, 1, "failure", None, exc_info)
        flt.filter(record)

        assert record.exc_text is not None
        assert secret not in record.exc_text
        assert "[REDACTED]" in record.exc_text

    def test_encoded_forms_are_redacted(self) -> None:
        """A secret inside a URL or a JSON body is often percent- or
        base64-encoded; those forms must be scrubbed too."""
        secret = "ctx+key/with=padding0123456789"
        flt = SensitiveValueFilter()
        flt.add_value(secret)
        encoded = urllib.parse.quote(secret, safe="")
        wrapped = base64.b64encode(secret.encode()).decode()

        assert secret not in flt.redact(f"GET /x?k={encoded}")
        assert encoded not in flt.redact(f"GET /x?k={encoded}")
        assert wrapped not in flt.redact(f"Authorization: Basic {wrapped}")

    def test_prefix_of_a_longer_secret_does_not_leave_a_tail(self) -> None:
        flt = SensitiveValueFilter()
        flt.add_value("itk_p_shared_prefix")
        flt.add_value("itk_p_shared_prefix_XYZ99999")

        assert flt.redact("t=itk_p_shared_prefix_XYZ99999") == "t=[REDACTED]"

    def test_malformed_format_call_does_not_raise_and_is_redacted(self) -> None:
        secret = "itk_p_secret_in_malformed_call_123456"
        flt = SensitiveValueFilter()
        flt.add_value(secret)
        record = logging.LogRecord("iltero", logging.INFO, __file__, 1, "%s %s", (secret,), None)

        flt.filter(record)  # must not raise TypeError

        assert secret not in record.getMessage()


class TestConfigureLogging:
    def test_debug_enables_debug_level(self) -> None:
        configure_logging(debug=True, clean=clean_log_text)
        logger = logging.getLogger("iltero")
        assert logger.level == logging.DEBUG

    def test_non_debug_is_info(self) -> None:
        configure_logging(debug=False, clean=clean_log_text)
        logger = logging.getLogger("iltero")
        assert logger.level == logging.INFO

    def test_httpx_pinned_at_warning_even_in_debug(self) -> None:
        configure_logging(debug=True, clean=clean_log_text)
        for name in ("httpx", "httpcore", "urllib3", "h11", "hpack", "http.client"):
            assert logging.getLogger(name).level == logging.WARNING, (
                f"{name} must be pinned to WARNING to prevent URL/header leaks"
            )

    def test_idempotent_no_handler_stacking(self) -> None:
        configure_logging(debug=True, clean=clean_log_text)
        configure_logging(debug=True, clean=clean_log_text)
        configure_logging(debug=False, clean=clean_log_text)
        logger = logging.getLogger("iltero")
        iltero_handlers = [h for h in logger.handlers if getattr(h, "_iltero_handler", False)]
        assert len(iltero_handlers) == 1

    def test_filter_installed_on_handler(self) -> None:
        configure_logging(debug=True, clean=clean_log_text)
        logger = logging.getLogger("iltero")
        handler = next(h for h in logger.handlers if getattr(h, "_iltero_handler", False))
        assert any(isinstance(f, SensitiveValueFilter) for f in handler.filters)

    def test_propagated_third_party_record_is_scrubbed_at_a_root_handler(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A pinned logger still emits at WARNING and propagates to root. The
        scrub must apply there too, not only on the ``iltero`` handler."""
        secret = "itk_p_root_handler_leak_canary_1234567"
        monkeypatch.setenv("ILTERO_TOKEN", secret)
        with patch("iltero.core.logging._filter_singleton", None):
            configure_logging(debug=True, clean=clean_log_text)
        root = logging.getLogger()
        stream = StringIO()
        handler = logging.StreamHandler(stream)
        root.addHandler(handler)
        try:
            logging.getLogger("httpx").warning("retrying %s", f"https://x/?t={secret}")
            logging.getLogger("some.third.party").error("body: %s", secret)
        finally:
            root.removeHandler(handler)

        assert secret not in stream.getvalue()
        assert "[REDACTED]" in stream.getvalue()

    def test_reset_restores_the_record_factory(self) -> None:
        before = logging.getLogRecordFactory()
        configure_logging(debug=False, clean=clean_log_text)
        assert logging.getLogRecordFactory() is not before
        reset_for_tests()
        assert logging.getLogRecordFactory() is before

    def test_token_substring_not_in_debug_output(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """End-to-end guarantee: a logger.debug() of a registered secret
        never surfaces in caplog records routed through our handler."""
        secret = "itk_p_end_to_end_leak_canary_value_9876"
        monkeypatch.setenv("ILTERO_TOKEN", secret)
        # Force a fresh filter so it picks up the monkeypatched env
        with patch("iltero.core.logging._filter_singleton", None):
            configure_logging(debug=True, clean=clean_log_text)
            flt = get_sensitive_filter()

        with caplog.at_level(logging.DEBUG, logger="iltero"):
            caplog.handler.addFilter(flt)
            try:
                logging.getLogger("iltero.test").debug("token=%s", secret)
            finally:
                caplog.handler.removeFilter(flt)

        for record in caplog.records:
            assert secret not in record.getMessage(), "secret leaked via record.getMessage()"


class TestCleanLines:
    """A log line cannot start a CI command, show a home folder, or break onto a second line."""

    @staticmethod
    def _formatted(message: str, *args: object, exc_info: Any = None) -> str:
        record = logging.LogRecord("iltero", logging.WARNING, __file__, 1, message, args, exc_info)
        return CleanFormatter(clean_log_text).format(record)

    @pytest.mark.parametrize(
        "path",
        [
            "/opt/tool\n::warning::forged",
            "/opt/tool\n##[error]forged",
            "/opt/tool\n##vso[task.setvariable]x",
            "/opt/tool\x1b[2J",
            "/opt/tool‮gnp.exe",
        ],
    )
    def test_a_message_stays_on_one_inert_line(self, path: str) -> None:
        line = self._formatted("the program at %s is not trusted", path)
        assert "\n" not in line and "\x1b" not in line and "‮" not in line
        assert "::warning::" not in line and "##[" not in line and "##vso[" not in line

    def test_a_home_folder_is_hidden(self) -> None:
        assert "/home/***" in self._formatted("cannot read /home/alice/project")

    def test_a_private_key_in_a_traceback_is_hidden_whole(self) -> None:
        key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
        try:
            raise ValueError(key)
        except ValueError:
            info = sys.exc_info()
        assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" not in self._formatted("failed", exc_info=info)

    def test_a_traceback_keeps_its_lines_and_each_is_cleaned(self) -> None:
        try:
            raise ValueError("bad\n::error::forged")
        except ValueError:
            info = sys.exc_info()
        lines = self._formatted("failed", exc_info=info).splitlines()
        assert len(lines) > 2
        assert not any(line.lstrip().startswith("::") for line in lines)
        assert all("::error::" not in line for line in lines)
