"""An environment name is the contract's environment key, whether an option or the project's file gives it."""

from __future__ import annotations

import pytest
from iltero_schemas.models.common.fields import EnvironmentKey
from pydantic import TypeAdapter, ValidationError

from iltero.config.schema import EnvironmentName, validate_environment_name
from iltero.core.exceptions import UsageError

# Names the contract accepts as an environment key, and names it refuses.
ACCEPTED = ["production", "1prod", "eu-west_2", "a" * 50]
REFUSED = ["Prod", "-prod", "_prod", "a" * 51, "prod\n::error::x", "prod env", "prod.eu"]


@pytest.mark.parametrize("value", ACCEPTED)
def test_a_name_the_contract_accepts_is_accepted(value: str) -> None:
    assert validate_environment_name(value, field="--environment") == value
    assert TypeAdapter(EnvironmentName).validate_python(value) == value
    assert TypeAdapter(EnvironmentKey).validate_python(value) == value


@pytest.mark.parametrize("value", REFUSED)
def test_a_name_the_contract_refuses_is_refused(value: str) -> None:
    with pytest.raises(UsageError, match="--environment: The value must be up to 50 lowercase letters"):
        validate_environment_name(value, field="--environment")
    with pytest.raises(ValidationError):
        TypeAdapter(EnvironmentName).validate_python(value)
    with pytest.raises(ValidationError):
        TypeAdapter(EnvironmentKey).validate_python(value)


@pytest.mark.parametrize("value", ["", "   "])
def test_an_empty_name_names_the_option(value: str) -> None:
    with pytest.raises(UsageError, match="--environment: The value cannot be empty"):
        validate_environment_name(value, field="--environment")


def test_a_name_in_the_project_s_file_with_a_trailing_newline_is_refused_by_the_pattern_alone() -> None:
    """The file's names are not stripped, so the pattern itself must refuse a trailing newline."""
    with pytest.raises(ValidationError):
        TypeAdapter(EnvironmentName).validate_python("prod\n")
