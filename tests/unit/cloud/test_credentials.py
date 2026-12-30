"""Credentials: each kind checks its shape, never shows its value, and is registered with the log filter."""

from __future__ import annotations

import pytest

from iltero.cloud.credentials import IDENTITY_TOKEN_MAX_LENGTH, IdentityToken, RunToken
from iltero.core.exceptions import UsageError, sanitize_error_message
from tests.unit.cloud.conftest import IDENTITY_TOKEN_VALUE, RUN_TOKEN_VALUE


class TestShape:
    @pytest.mark.parametrize("value", ["", "irt_short", "itk" + "_" + "R" * 43, RUN_TOKEN_VALUE + "x"])
    def test_a_run_token_of_another_shape_is_refused(self, value: str) -> None:
        with pytest.raises(UsageError):
            RunToken(value)

    @pytest.mark.parametrize("value", ["", "a.b", "a.b.c d", "a.b.c\n", "a.b.c\x00"])
    def test_an_identity_token_of_another_shape_is_refused(self, value: str) -> None:
        with pytest.raises(UsageError):
            IdentityToken(value)

    def test_an_identity_token_over_the_cap_is_refused(self) -> None:
        with pytest.raises(UsageError):
            IdentityToken("a.b." + "c" * IDENTITY_TOKEN_MAX_LENGTH)

    @pytest.mark.parametrize("ending", ["\n", "\r\n"])
    def test_one_trailing_line_break_is_removed(self, ending: str) -> None:
        assert IdentityToken.from_text(IDENTITY_TOKEN_VALUE + ending) == IdentityToken(IDENTITY_TOKEN_VALUE)

    def test_a_second_line_break_is_refused(self) -> None:
        with pytest.raises(UsageError):
            IdentityToken.from_text(IDENTITY_TOKEN_VALUE + "\n\n")


class TestNeverShown:
    def test_printing_shows_the_kind_and_not_the_value(self, run_token: RunToken) -> None:
        assert repr(run_token) == str(run_token) == "RunToken([REDACTED])"
        assert RUN_TOKEN_VALUE not in f"{run_token!r} {run_token}"

    def test_the_value_is_registered_with_the_log_filter(self, identity_token: IdentityToken) -> None:
        assert IDENTITY_TOKEN_VALUE not in sanitize_error_message(f"failed with {IDENTITY_TOKEN_VALUE}")

    def test_two_kinds_with_one_value_are_not_equal(self) -> None:
        assert RunToken(RUN_TOKEN_VALUE) == RunToken(RUN_TOKEN_VALUE)
        assert IdentityToken(IDENTITY_TOKEN_VALUE) != RunToken(RUN_TOKEN_VALUE)
