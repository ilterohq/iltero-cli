"""Post-verify holds the state it is given to the state post-deploy read, by the digest the record names it by.

In a local run that digest is taken from the state as the record's redaction policy leaves it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from iltero.core.exit_codes import ExitCode
from tests.unit.commands.iac.test_iac_check_post_verify import (
    QUIET,
    REFRESH,
    Run,
    _edited_reading,
    deployed,
    post_verify,
    run,
)

__all__ = ["deployed", "run"]

STATE = "verified.state.json"


def test_the_same_state_written_out_again_is_the_state_post_deploy_read(deployed: Run, tmp_path: Path) -> None:
    """A local run names the state by a digest of its content, so other spacing and key order do not
    matter."""
    document = json.loads((REFRESH / "verified.state.json").read_bytes())
    other = tmp_path / "other.state.json"
    other.write_text(json.dumps(document, indent=4, sort_keys=True), encoding="utf-8")
    code, output = deployed(*post_verify(*QUIET), "--state", other)
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output


def _config(document: dict[str, Any]) -> dict[str, Any]:
    (config,) = [
        entry for entry in document["values"]["root_module"]["resources"] if entry["address"] == "terraform_data.config"
    ]
    return config


def test_a_state_from_before_an_in_place_change_is_refused(deployed: Run, tmp_path: Path) -> None:
    """A state with another value for a resource, such as the state from before an apply that changed it in place, has
    another digest."""
    earlier = _edited_reading(
        tmp_path, "verified.state.json", lambda document: _config(document)["values"].update(output="before the apply")
    )
    code, output = deployed(*post_verify(*QUIET), "--state", earlier)
    assert code == ExitCode.INVALID_INPUT and "not the state after the apply that the post-deploy stage read" in output


def test_a_state_another_terraform_version_wrote_is_refused(deployed: Run, tmp_path: Path) -> None:
    """The digest leaves the tool's version out, so post-verify holds the version to the record on its own."""
    other = _edited_reading(
        tmp_path, "verified.state.json", lambda document: document.update(terraform_version="1.13.0")
    )
    code, output = deployed(*post_verify(*QUIET), "--state", other)
    assert code == ExitCode.INVALID_INPUT and "not the state after the apply that the post-deploy stage read" in output


def test_a_state_that_differs_only_in_a_value_the_policy_hides_is_the_state_post_deploy_read(
    deployed: Run, tmp_path: Path
) -> None:
    """A value the state marks sensitive is hidden before the digest is taken. Post-verify checks again only values
    redacted under the same policy, so such a value never changes a check's result."""

    def edit(document: dict[str, Any]) -> None:
        # Terraform marks the password's bcrypt hash sensitive, and no other value in the state copies it.
        (password,) = [
            e for e in document["values"]["root_module"]["resources"] if e["address"] == "random_password.db"
        ]
        assert password["sensitive_values"]["bcrypt_hash"] is True
        password["values"]["bcrypt_hash"] = "$2a$10$" + "x" * 53

    code, output = deployed(*post_verify(*QUIET), "--state", _edited_reading(tmp_path, STATE, edit))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output


def test_a_state_whose_sensitive_flag_changed_is_refused(deployed: Run, tmp_path: Path) -> None:
    """Which values the state marks sensitive is part of what the digest covers."""

    def edit(document: dict[str, Any]) -> None:
        _config(document)["sensitive_values"]["output"] = True

    code, output = deployed(*post_verify(*QUIET), "--state", _edited_reading(tmp_path, STATE, edit))
    assert code == ExitCode.INVALID_INPUT and "not the state after the apply that the post-deploy stage read" in output


def test_a_second_reading_whose_state_cannot_be_redacted_is_refused(deployed: Run, tmp_path: Path) -> None:
    """The identities name the state the second reading read. In a local run, a state of a shape Terraform
    does not write cannot be named."""

    def edit(document: dict[str, Any]) -> None:
        document["prior_state"]["another_key"] = True

    second = _edited_reading(tmp_path, QUIET[1], edit)
    code, output = deployed(*post_verify(QUIET[0], second))
    assert code == ExitCode.INVALID_INPUT and f"edited-{QUIET[1]}" in output, output


def test_a_changed_redaction_policy_is_refused_before_any_state_is_named(deployed: Run, tmp_path: Path) -> None:
    """The state's digest is taken under the record's policy, so a project whose policy changed is refused first."""
    config = tmp_path / "project" / ".iltero" / "config.yml"
    config.write_text(config.read_text().replace("additional_paths: []", "additional_paths: [input]"), encoding="utf-8")
    # A state the CLI could not redact: had it been named first, its refusal would be the message.
    odd = _edited_reading(tmp_path, STATE, lambda document: document.update(another_key=True))
    code, output = deployed(*post_verify(*QUIET), "--state", odd)
    assert code == ExitCode.INVALID_INPUT and "redaction policy changed" in output, output
