"""Tests for identifier validators."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from iltero_schemas.models.common.device_names import WINDOWS_DEVICE_NAMES
from iltero_schemas.models.common.fields import TIMESTAMP_PATTERN as CONTRACT_TIMESTAMP_PATTERN

from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode
from iltero.core.validation import (
    BRANCH_PATTERN,
    RESOURCE_ID_PATTERN,
    SLUG_PATTERN,
    TIMESTAMP_PATTERN,
    UUID_PATTERN,
    WINDOWS_RESERVED_NAMES,
    in_pairs,
    paired_once_each,
    validate_branch_name,
    validate_commit_sha,
    validate_slug,
    validate_timestamp,
    validate_unit_name,
)


class TestAccepted:
    def test_unit_name(self) -> None:
        assert validate_unit_name(field="f", value="root") == "root"
        assert validate_unit_name(field="f", value="network_layer-2") == "network_layer-2"

    def test_unit_name_lowercased(self) -> None:
        assert validate_unit_name("Network", field="unit") == "network"

    def test_slug_lowercased(self) -> None:
        assert validate_slug(field="f", value="My-Team") == "my-team"

    def test_branch_name(self) -> None:
        assert validate_branch_name(field="f", value="release/2026.09") == "release/2026.09"

    def test_commit_sha_lowercased(self) -> None:
        assert validate_commit_sha(field="f", value="0507A83") == "0507a83"


class TestRejected:
    @pytest.mark.parametrize(
        ("validator", "value"),
        [
            (validate_unit_name, "a" * 65),
            (validate_unit_name, "unit/../etc"),
            (validate_unit_name, "unit\nname"),
            (validate_unit_name, "--rf"),
            (validate_slug, "abc-"),
            (validate_slug, "a" * 64),
            (validate_slug, "Bad_Slug"),
            (validate_branch_name, "../main"),
            (validate_branch_name, "/main"),
            (validate_branch_name, "main/"),
            (validate_branch_name, "main branch"),
            (validate_branch_name, "-D"),
            (validate_commit_sha, "abc12"),
            (validate_commit_sha, "g" * 40),
        ],
    )
    def test_invalid_values_are_usage_errors(self, validator: Callable[..., str], value: str) -> None:
        with pytest.raises(UsageError) as info:
            validator(value, field="f")
        assert info.value.code is ExitCode.USAGE_ERROR

    def test_patterns_reject_a_trailing_newline_by_themselves(self) -> None:
        """The guarantee lives in the pattern, not in ``strip``."""
        for pattern in (UUID_PATTERN, RESOURCE_ID_PATTERN, SLUG_PATTERN, BRANCH_PATTERN):
            assert pattern.fullmatch("abcdefgh\n") is None

    @pytest.mark.parametrize("value", ["CON", "nul", "COM0", "COM1", "lpt0", "lpt9", "Aux"])
    def test_windows_reserved_names_are_refused_as_path_components(self, value: str) -> None:
        with pytest.raises(UsageError, match="reserved device name"):
            validate_unit_name(value, field="unit")


def test_the_timestamp_shape_is_the_one_the_contract_carries() -> None:
    """``core`` holds no contract import, so the two copies are held together here instead."""
    assert TIMESTAMP_PATTERN.pattern == CONTRACT_TIMESTAMP_PATTERN.strip("^$")


def test_the_windows_reserved_names_are_the_ones_the_contract_refuses() -> None:
    """``core`` holds no contract import, so the two copies are held together here instead."""
    assert WINDOWS_RESERVED_NAMES == WINDOWS_DEVICE_NAMES


def test_a_time_written_any_other_way_is_a_usage_error() -> None:
    assert validate_timestamp("2026-12-31T00:00:00.000Z", field="--valid-until") == "2026-12-31T00:00:00.000Z"
    for value in ("next year", "2026-12-31", "2026-12-31T00:00:00+01:00", "2026-12-31T00:00:00.000z"):
        with pytest.raises(UsageError, match="2026-12-31T00:00:00.000Z"):
            validate_timestamp(value, field="--valid-until")
    # Surrounding whitespace is trimmed, as it is for every value this module reads.
    assert validate_timestamp("  2026-12-31T00:00:00.000Z  ", field="--valid-until").endswith("Z")


def test_two_repeatable_options_are_read_as_pairs() -> None:
    assert paired_once_each(["a", "b"], [1, 2], left_flag="--x", right_flag="--y", subject="z") == [("a", 1), ("b", 2)]
    with pytest.raises(UsageError, match="in pairs"):
        paired_once_each(["a"], [], left_flag="--x", right_flag="--y", subject="z")
    with pytest.raises(UsageError, match="Given more than once: .*Give one z"):
        paired_once_each(["a", "a"], [1, 2], left_flag="--x", right_flag="--y", subject="z")


def test_two_repeatable_options_may_be_read_as_pairs_whose_names_repeat() -> None:
    assert in_pairs(["a", "a"], [1, 2], left_flag="--x", right_flag="--y") == [("a", 1), ("a", 2)]
    with pytest.raises(UsageError, match="in pairs"):
        in_pairs(["a"], [], left_flag="--x", right_flag="--y")
