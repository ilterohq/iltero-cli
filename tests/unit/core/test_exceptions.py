"""Tests for sanitize_error_message.

The traceback path (``cli_main`` → ``traceback.format_exc`` →
``sanitize_error_message``) must redact the same values covered by the
runtime logging filter, plus JWT-shaped tokens.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from iltero.core.exceptions import (
    EvaluatorError,
    IlteroError,
    IntegrityError,
    InvalidInputError,
    RecordNotSavedError,
    SourceNotIdentifiedError,
    UsageError,
    sanitize_error_message,
)
from iltero.core.exit_codes import ExitCode
from iltero.core.logging import SensitiveValueFilter, get_sensitive_filter

# Built from parts so a secret scanner does not mistake the test key below for a real one.
_RSA_KEY = "RSA " + "PRIVATE KEY"


class TestSanitizeErrorMessage:
    def test_empty_message_returns_placeholder(self) -> None:
        assert sanitize_error_message("") == "An error occurred"

    def test_truncates_long_message(self) -> None:
        result = sanitize_error_message("x" * 1000, max_length=50)
        assert result.endswith("...")
        assert len(result) <= 53

    @pytest.mark.parametrize(
        "token", ["ilt_abc123def456", "ilt_p_abc-123_def456", "itk_p_abc123def456", "irt" + "_abc123def456ghi789"]
    )
    def test_redacts_iltero_tokens(self, token: str) -> None:
        result = sanitize_error_message(f"token {token} failed")
        assert token[4:] not in result
        assert token[:4] + "***" in result

    def test_redacts_bearer_header(self) -> None:
        result = sanitize_error_message("Authorization: Bearer abc.def.ghi")
        assert "abc.def.ghi" not in result
        assert "Bearer ***" in result

    def test_redacts_jwt(self) -> None:
        jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0"
            ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        result = sanitize_error_message(f"exchange failed for token {jwt}")
        assert jwt not in result
        assert "[JWT_REDACTED]" in result

    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            ("/Users/alice/secret.key", "/Users/***"),
            ("/home/alice/secret.key", "/home/***"),
            ("C:\\Users\\alice\\secret.key", "C:\\Users\\***"),
        ],
    )
    def test_redacts_home_path(self, path: str, expected: str) -> None:
        result = sanitize_error_message(f"file {path} missing")
        assert "alice" not in result
        assert expected in result

    @pytest.mark.parametrize(
        "path", ["/tmp/audit/home/x/scratch", "/srv/Users/alice/x", "D:\\data\\C:\\Users", "~/home/x"]
    )
    def test_a_folder_named_home_deeper_in_a_path_is_shown_as_it_is(self, path: str) -> None:
        assert sanitize_error_message(f"cannot read {path}") == f"cannot read {path}"

    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            ("/mnt/c/Users/alice/x", "/mnt/c/Users/***/x"),
            ("/var/home/alice/x", "/var/home/***/x"),
            ("/System/Volumes/Data/Users/alice/x", "/System/Volumes/Data/Users/***/x"),
            ("C:\\\\Users\\\\alice\\\\x", "C:\\Users\\***"),
        ],
    )
    def test_a_home_folder_under_a_prefix_that_holds_home_folders_is_hidden(self, path: str, expected: str) -> None:
        result = sanitize_error_message(f"cannot read {path}")
        assert "alice" not in result and expected in result

    def test_a_home_folder_after_a_quote_or_an_equals_sign_is_still_hidden(self) -> None:
        assert (
            sanitize_error_message("path='/home/alice/x' dir=/Users/alice/y") == "path='/home/***/x' dir=/Users/***/y"
        )

    @pytest.mark.parametrize(
        "key", ["password", "secret", "api_key", "token", "Token", "access_token", "client_secret", "private_key"]
    )
    @pytest.mark.parametrize("quote", ['"', "'"])
    def test_redacts_credential_fields_in_json_and_dict_reprs(self, key: str, quote: str) -> None:
        result = sanitize_error_message(f"body: {{{quote}{key}{quote}: {quote}hunter2-hunter2{quote}, 'id': 'x'}}")
        assert "hunter2" not in result
        assert "'id': 'x'" in result

    def test_redacts_credential_fields_in_query_strings(self) -> None:
        result = sanitize_error_message("GET /x?access_token=hunter2hunter2&id=7")
        assert "hunter2" not in result
        assert "id=7" in result

    @pytest.mark.parametrize(
        ("text", "kept"),
        [
            ("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123", "ghp_***"),
            ("AKIAIOSFODNN7EXAMPLE", "AKIA***"),
            ("Authorization: basic dXNlcjpwYXNz", "basic ***"),
            ("Authorization: token ghs_abc.def", "token ***"),
            (f"-----BEGIN {_RSA_KEY}-----\nMIIE\n-----END {_RSA_KEY}-----", "[KEY_REDACTED]"),
            ("-----BEGIN PRIVATE KEY-----\nMIIE", "[KEY_REDACTED]"),
        ],
    )
    def test_redacts_other_credential_shapes(self, text: str, kept: str) -> None:
        result = sanitize_error_message(text)
        assert kept in result
        assert "MIIE" not in result and "EXAMPLE" not in result and "QRSTUV" not in result and "dXNl" not in result

    def test_jwt_at_the_end_of_a_long_message_is_fully_redacted(self) -> None:
        jwt = "eyJ" + "a" * 400 + ".eyJ" + "b" * 400 + "." + "c" * 200
        result = sanitize_error_message("x" * 480 + " token " + jwt)
        assert "eyJ" not in result
        assert "aaaaaaaa" not in result

    def test_oversized_input_is_bounded(self) -> None:
        result = sanitize_error_message("y" * (200 * 1024))
        assert len(result) <= 504

    def test_truncation_cannot_expose_the_prefix_of_a_registered_value(self) -> None:
        secret = "itk_p_supersecretvalue_ABCDEFGHIJKLMNOP"
        get_sensitive_filter().add_value(secret)

        result = sanitize_error_message("x" * 490 + " " + secret)

        assert "itk_p_sup" not in result
        assert result.endswith("...")

    def test_redacts_live_filter_values(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Integration: runtime-registered secrets flow through the filter."""
        monkeypatch.setenv("ILTERO_TOKEN", "itk_p_live_filter_integration_canary_1234")
        # Reset the module-wide singleton so it picks up the new env
        with patch("iltero.core.logging._filter_singleton", None):
            filter_ref = get_sensitive_filter()
            assert isinstance(filter_ref, SensitiveValueFilter)
            result = sanitize_error_message("failed with itk_p_live_filter_integration_canary_1234 body")
        assert "itk_p_live_filter_integration_canary_1234" not in result
        assert "[REDACTED]" in result


class TestErrorClasses:
    @pytest.mark.parametrize(
        ("cls", "code"),
        [
            (UsageError, ExitCode.USAGE_ERROR),
            (EvaluatorError, ExitCode.EVALUATOR_ERROR),
            (InvalidInputError, ExitCode.INVALID_INPUT),
            (RecordNotSavedError, ExitCode.RECORD_NOT_SAVED),
            (SourceNotIdentifiedError, ExitCode.SOURCE_NOT_IDENTIFIED),
            (IntegrityError, ExitCode.INTEGRITY_FAILED),
        ],
    )
    def test_each_class_fixes_its_code(self, cls: type[IlteroError], code: ExitCode) -> None:
        err = cls("boom")
        assert err.code is code
        assert isinstance(err, IlteroError)

    def test_message_is_sanitised_at_construction(self) -> None:
        err = UsageError("bad token ilt_abc123def456 at /Users/alice/x")
        assert "abc123def456" not in err.message
        assert "alice" not in err.message
        assert str(err) == err.message

    def test_no_subclass_maps_to_a_waivable_code(self) -> None:
        """No error class exits 0, 1 or 3: a raised error is never a verdict."""
        codes = [cls("x").code for cls in IlteroError.__subclasses__()]
        assert codes
        assert not set(codes) & {ExitCode.OK, ExitCode.ASSERTION_FAILED, ExitCode.INDETERMINATE}

    def test_no_two_subclasses_share_a_code(self) -> None:
        codes = [cls("x").code for cls in IlteroError.__subclasses__()]
        assert len(codes) == len(set(codes))

    @pytest.mark.parametrize("code", [ExitCode.OK, ExitCode.ASSERTION_FAILED, ExitCode.INDETERMINATE])
    def test_base_class_refuses_verdict_codes(self, code: ExitCode) -> None:
        with pytest.raises(ValueError):
            IlteroError("x", code)
