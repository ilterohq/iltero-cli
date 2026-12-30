"""Post-deploy names the state by the digest the record names it by, in the record and in its refusal notes.

In a local run that digest is taken from the state as the record's redaction policy leaves it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.core.exit_codes import ExitCode
from tests.plan_digests import tool_run_state
from tests.unit.commands.iac.test_iac_check_post_deploy import (
    APPLY,
    Run,
    notes,
    plan,
    post_deploy,
    record,
    run,
    snapshot,
)

__all__ = ["run"]


def test_a_refused_attempt_s_note_names_each_given_file_by_its_name_alone(run: Run, tmp_path: Path) -> None:
    """In a local run, a note names no digest of the plan and the apply log it was given. It names the state
    by the digest the record names it by, and the note is still written."""
    run(*plan("create"))
    code, output = run(*post_deploy("create", log="change"))
    assert code == ExitCode.INVALID_INPUT, output
    (note,) = notes(tmp_path, "post-deploy-refused")
    assert {name: noted["digest"] for name, noted in note["inputs"].items()} == {
        "applied_plan": None,
        "apply_log": None,
        "state": tool_run_state(load_state(APPLY / "create.state.json")).digest.value,
    }
    assert note["inputs"]["apply_log"]["name"] == "change.apply.ndjson"


def test_a_state_the_contract_cannot_redact_is_refused_and_leaves_a_note(run: Run, tmp_path: Path) -> None:
    """In a local run the record names the state by its redacted digest. A state of a shape Terraform does
    not write cannot be redacted, so the stage stops, and the note names no digest of that state."""
    run(*plan("create"))
    document = json.loads((APPLY / "create.state.json").read_bytes())
    document["another_key"] = True
    odd = tmp_path / "odd.state.json"
    odd.write_text(json.dumps(document), encoding="utf-8")
    files = ("--apply-log", str(APPLY / "create.apply.ndjson"), "--state", str(odd))
    code, output = run("--stage", "post_deploy", "--plan", str(APPLY / "create.plan.json"), *files)
    assert code == ExitCode.INVALID_INPUT and "odd.state.json" in output, output
    (note,) = notes(tmp_path, "post-deploy-refused")
    assert note["check"]["id"] == "state_not_named" and note["inputs"]["state"]["digest"] is None


@pytest.mark.parametrize("holder", ["current resource", "data source", "output"])
def test_a_secret_made_during_the_apply_is_hidden_in_the_kept_apply_log(run: Run, tmp_path: Path, holder: str) -> None:
    """The plan cannot mark a value that did not exist yet. The state after the apply does, so an error summary that
    repeats one is kept without it."""
    secret = "made-up-value-of-this-apply"
    state = json.loads((APPLY / "errored.state.json").read_bytes())
    resources = state["values"]["root_module"]["resources"]
    if holder == "current resource":
        password = next(entry for entry in resources if entry["address"] == "random_password.db")
        password["values"]["result"] = secret
    elif holder == "data source":
        source = next(entry for entry in resources if entry["mode"] == "data")
        source["values"]["content"], source["sensitive_values"] = secret, {"content": True}
    else:
        state["values"]["outputs"]["password"]["value"] = secret
    given_state = tmp_path / "given.state.json"
    given_state.write_text(json.dumps(state), encoding="utf-8")
    log = (APPLY / "errored.apply.ndjson").read_text(encoding="utf-8")
    quoted = '"summary":"Create local file error"'
    assert log.count(quoted) == 1
    given_log = tmp_path / "given.apply.ndjson"
    # Plain words around the copy, so no rule about how a value looks hides it.
    given_log.write_text(log.replace(quoted, f'"summary":"Could not store {secret} in the file"'), encoding="utf-8")

    run(*plan("errored"))
    files = ("--apply-log", str(given_log), "--state", str(given_state))
    code, output = run("--stage", "post_deploy", "--plan", str(APPLY / "errored.plan.json"), *files)
    assert "post_deploy" in record(tmp_path)["stages"], (code, output)
    assert secret not in output
    assert all(secret.encode() not in content for content in snapshot(tmp_path / "out").values())


@pytest.mark.parametrize(
    ("name", "warning"),
    [
        ("errored", "Warning: The apply failed: the apply log reports 1 error."),
        ("killed", "Warning: The apply log was cut short, so it does not show whether the apply finished."),
        ("create", None),
    ],
)
def test_post_deploy_warns_when_the_log_does_not_show_a_finished_apply(
    run: Run, tmp_path: Path, name: str, warning: str | None
) -> None:
    run(*plan(name))
    _, output = run(*post_deploy(name))
    assert "post_deploy" in record(tmp_path)["stages"], output
    said = " ".join(output.split())
    assert (warning in said) if warning else ("The apply" not in said)
