"""``iltero iac check --stage post_verify`` without an evaluator, on real readings taken after a real apply.

The fixtures under ``terraform/refresh/`` are one apply and four refresh-only readings of the state it left: two
with nothing changed, then two after a managed file was edited by hand. These tests cover what post-verify adds
to the record, and when it refuses to add anything. The verdicts need the real evaluator; they are in
``tests/smoke/iac/test_post_verify.py``.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.adapters.terraform.refresh import load_refresh_plan
from iltero.assurance.iac.context.deployment import read_back_blocks
from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage
from iltero.assurance.redaction.policy import policy_from_config
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project
from tests.plan_digests import tool_run_state
from tests.signing_keys_helper import signing_keys_source

REFRESH = TERRAFORM_FIXTURES / "refresh"
APPLY = TERRAFORM_FIXTURES / "apply"
# The fixture apply ran from 02:28:12.95 to 02:28:13.29 (UTC). The plan stage runs before it, the post-deploy stage
# right after it, and the post-verify stage after the last reading.
BEFORE_THE_APPLY = "2026-10-29T02:28:00.000Z"
RIGHT_AFTER_THE_APPLY = "2026-10-29T02:28:13.300Z"
AFTER_THE_READINGS = "2026-10-29T02:35:00.000Z"
POST_DEPLOY = (
    "--stage",
    "post_deploy",
    "--plan",
    str(REFRESH / "verified.plan.json"),
    "--apply-log",
    str(REFRESH / "verified.apply.ndjson"),
    "--state",
    str(REFRESH / "verified.state.json"),
)
Run = Callable[..., tuple[int, str]]


def post_verify(first: str, second: str, *extra: str) -> tuple[str, ...]:
    """The post-verify options for two readings, by their fixture names."""
    return (
        "--stage",
        "post_verify",
        "--refresh-plan",
        str(REFRESH / first),
        "--refresh-plan",
        str(REFRESH / second),
        *extra,
    )


QUIET = ("verified.refresh-1.json", "verified.refresh-2.json")
DRIFTED = ("drifted.refresh-1.json", "drifted.refresh-2.json")


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    """Run the real entry point with no evaluator, at the times the fixtures need."""
    project = git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED")
    monkeypatch.chdir(project)
    for module in (plan_stage, post_deploy_stage, post_verify_stage):
        monkeypatch.setattr(module, "resolve_opa", lambda override: None)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: RIGHT_AFTER_THE_APPLY)
    monkeypatch.setattr(post_verify_stage, "now_rfc3339_milliseconds", lambda: AFTER_THE_READINGS)

    def _run(*argv: str) -> tuple[int, str]:
        full = [
            "iltero",
            "--scratch-dir",
            str(tmp_path / "state"),
            "iac",
            "check",
            *argv,
            "--out",
            str(tmp_path / "out"),
        ]
        monkeypatch.setattr(sys, "argv", full)
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


@pytest.fixture
def deployed(run: Run) -> Run:
    """The plan stage and the post-deploy stage of the fixture apply, recorded."""
    code, output = run("--stage", "plan", "--plan", str(REFRESH / "verified.plan.json"))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    code, output = run(*POST_DEPLOY)
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    return run


def _unit(tmp_path: Path) -> Path:
    return tmp_path / "out" / "units" / "root"


def _record(tmp_path: Path) -> CAR:
    return CAR.model_validate(json.loads((_unit(tmp_path) / "car.json").read_bytes()))


def _files(tmp_path: Path) -> dict[str, bytes]:
    out = tmp_path / "out"
    return {str(path.relative_to(out)): path.read_bytes() for path in sorted(out.rglob("*")) if path.is_file()}


def test_readings_with_nothing_changed_add_the_stage_and_a_drift_check_with_no_difference(
    deployed: Run, tmp_path: Path
) -> None:
    code, output = deployed(*post_verify(*QUIET))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    car = _record(tmp_path)
    assert Stage.POST_VERIFY in car.stages and car.change.drift_check is not None
    check = car.change.drift_check
    assert (check.differences, check.differences_count, check.first_reading_only_differences) == ([], 0, [])
    assert (check.first_reading_at, check.second_reading_at) == ("2026-10-29T02:28:13Z", "2026-10-29T02:29:15Z")
    # A local run names no digest of a reading: the record never keeps the readings, which hold every value.
    assert (check.first_reading_digest, check.second_reading_digest) == (None, None)
    assert check.minimum_interval_seconds == 60
    assert car.change.identity is not None and check.resources_read == len(car.change.identity.resolved) + len(
        car.change.identity.unresolved
    )
    assert (check.run_id, check.change_digest) == (car.run.id, car.change.digest)


def test_a_resource_that_differs_in_both_readings_has_drifted(deployed: Run, tmp_path: Path) -> None:
    code, output = deployed(*post_verify(*DRIFTED))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP, ExitCode.ASSERTION_FAILED), output
    check = _record(tmp_path).change.drift_check
    assert check is not None
    assert [(d.address, d.difference) for d in check.differences] == [("local_file.manifest", "deleted")]
    assert check.first_reading_only_differences == []


def test_a_resource_that_differs_in_the_latest_reading_only_has_drifted(deployed: Run, tmp_path: Path) -> None:
    """It changed or went after the first reading, so the latest reading is the one that counts."""
    code, output = deployed(*post_verify(QUIET[0], DRIFTED[1]))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    check = _record(tmp_path).change.drift_check
    assert check is not None
    assert [(d.address, d.difference) for d in check.differences] == [("local_file.manifest", "deleted")]
    assert check.first_reading_only_differences == []


def test_a_resource_that_differs_in_the_first_reading_only_is_listed_apart_and_has_not_drifted(
    deployed: Run, tmp_path: Path
) -> None:
    # The quiet second reading, dated after the drifted first one: the resource was back by the latest reading.
    later = _edited_reading(tmp_path, QUIET[1], lambda document: document.update(timestamp="2026-10-29T02:30:17Z"))
    code, output = deployed(
        "--stage", "post_verify", "--refresh-plan", str(REFRESH / DRIFTED[0]), "--refresh-plan", later
    )
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    check = _record(tmp_path).change.drift_check
    assert check is not None and check.differences == []
    assert [(d.address, d.difference) for d in check.first_reading_only_differences] == [
        ("local_file.manifest", "deleted")
    ]


def test_the_identities_the_second_reading_holds_are_kept_beside_the_stage(deployed: Run, tmp_path: Path) -> None:
    deployed(*post_verify(*DRIFTED))
    kept = _unit(tmp_path) / "post_verify" / "resource-identities.json"
    document = json.loads(kept.read_bytes())
    assert document["sources"]["read_from"] == "refresh_plan" and document["sources"]["plan"] is None
    # In a local run, the state the second reading read is named by its digest as the redaction policy leaves
    # it.
    expected = tool_run_state(load_refresh_plan(REFRESH / DRIFTED[1]).state).digest
    named = document["sources"]["state"]
    assert (named["digest"], named["digest_version"]) == (expected.value, expected.version)
    # The resource gone from the cloud is gone from the reading too. The record's own identities stay as declared.
    addresses = {binding["iac"]["address"] for binding in document["resolved"]} | {
        item["address"] for item in document["unresolved"]
    }
    car = _record(tmp_path)
    assert car.change.identity is not None and car.change.identity.sources.read_from == "state_file"
    assert "local_file.manifest" not in addresses
    listed = {ref.ref_id: ref.digest for ref in car.evidence_refs}
    assert listed["post_verify/resource-identities.json"] == digest(kept.read_bytes())


def test_the_record_with_its_post_verify_stage_verifies(deployed: Run, tmp_path: Path) -> None:
    deployed(*post_verify(*QUIET))
    assert (
        verify_record(
            load_record(_unit(tmp_path)),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )
    stages = _record(tmp_path).stages
    kinds = (stages[Stage.POST_DEPLOY].redaction.input.kind, stages[Stage.POST_VERIFY].redaction.input.kind)
    assert kinds == ("deployment", "drift_check")


@pytest.mark.parametrize(
    ("argv", "says"),
    [
        (("--stage", "post_verify", "--refresh-plan", str(REFRESH / QUIET[0])), "requires two readings"),
        (post_verify(*QUIET, "--minimum-interval-seconds", "0"), "from 1 to 86400"),
        (post_verify(*QUIET, "--plan", str(REFRESH / "verified.plan.json")), "does not accept --plan"),
        (post_verify(*QUIET, "--advisory"), "does not accept --advisory"),
    ],
    ids=["one reading", "no interval", "a plan", "advisory"],
)
def test_options_post_verify_cannot_use_are_refused_and_nothing_changes(
    deployed: Run, tmp_path: Path, argv: tuple[str, ...], says: str
) -> None:
    before = _files(tmp_path)
    code, output = deployed(*argv)
    assert code == ExitCode.USAGE_ERROR and says in output, output
    assert _files(tmp_path) == before


@pytest.mark.parametrize(
    ("readings", "extra", "says"),
    [
        ((QUIET[1], DRIFTED[0]), (), "0 seconds after the first. Take it at least 60 seconds after"),
        ((QUIET[0], QUIET[0]), (), "the same file"),
        ((QUIET[1], QUIET[0]), (), "Take it at least 60 seconds after"),
        (QUIET, ("--minimum-interval-seconds", "120"), "Take it at least 120 seconds after"),
    ],
    ids=["too close", "the same reading twice", "in the wrong order", "closer than asked"],
)
def test_readings_that_are_not_two_readings_far_enough_apart_are_refused(
    deployed: Run, tmp_path: Path, readings: tuple[str, str], extra: tuple[str, ...], says: str
) -> None:
    before = _files(tmp_path)
    code, output = deployed(*post_verify(*readings, *extra))
    assert code == ExitCode.INVALID_INPUT and says in output, output
    assert _files(tmp_path) == before


def test_a_reading_taken_before_the_post_deploy_stage_is_refused(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: "2026-10-29T02:29:00.000Z")
    run("--stage", "plan", "--plan", str(REFRESH / "verified.plan.json"))
    run(*POST_DEPLOY)
    code, output = run(*post_verify(*QUIET))
    assert code == ExitCode.INVALID_INPUT and "before the apply ended or before the post-deploy stage" in output


def test_a_reading_holding_a_resource_the_deployment_did_not_leave_is_refused(deployed: Run, tmp_path: Path) -> None:
    document: dict[str, Any] = json.loads((REFRESH / QUIET[1]).read_bytes())
    resources = document["prior_state"]["values"]["root_module"]["resources"]
    managed = next(
        resource for resource in resources if resource["mode"] == "managed" and resource["type"] == "random_id"
    )
    resources.append({**managed, "address": "random_id.added_later", "name": "added_later"})
    changed = tmp_path / "changed.json"
    changed.write_text(json.dumps(document), encoding="utf-8")
    code, output = deployed(
        "--stage", "post_verify", "--refresh-plan", str(REFRESH / QUIET[0]), "--refresh-plan", str(changed)
    )
    assert code == ExitCode.INVALID_INPUT and "does not hold exactly the resources the deployment left" in output, (
        output
    )


def test_a_record_without_its_post_deploy_stage_is_refused(run: Run, tmp_path: Path) -> None:
    run("--stage", "plan", "--plan", str(REFRESH / "verified.plan.json"))
    code, output = run(*post_verify(*QUIET))
    assert code == ExitCode.INVALID_INPUT and "no post-deploy stage" in output


@pytest.mark.parametrize("stage", ["plan", "post_deploy"])
@pytest.mark.parametrize(
    "option",
    [("--refresh-plan", str(REFRESH / QUIET[0])), ("--minimum-interval-seconds", "60"), ("--no-fail-on-difference",)],
    ids=["refresh plan", "interval", "fail on difference"],
)
def test_another_stage_refuses_the_post_verify_options(run: Run, stage: str, option: tuple[str, ...]) -> None:
    code, output = run("--stage", stage, *option)
    assert code == ExitCode.USAGE_ERROR and "stage does not accept" in output, output


def test_a_project_that_left_post_verify_out_since_the_plan_stage_cannot_run_it(deployed: Run, tmp_path: Path) -> None:
    """The drift check is built in, so the project's scope now contradicts the stage it asks for."""
    config = Path.cwd() / ".iltero" / "config.yml"
    config.write_text(
        config.read_text(encoding="utf-8").replace("out_of_scope: []", "out_of_scope: [post_verify]"), encoding="utf-8"
    )
    code, output = deployed(*post_verify(*QUIET))
    assert code == ExitCode.USAGE_ERROR and "leaves post_verify out of scope" in output


def _drift_claim(tmp_path: Path) -> str:
    report = verify_record(
        load_record(_unit(tmp_path)),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    return next(claim.value for claim in report.claims if claim.key == "drift_check")


def test_verify_says_what_the_readings_found_and_what_they_cannot_see(deployed: Run, tmp_path: Path) -> None:
    deployed(*post_verify(*DRIFTED))
    said = _drift_claim(tmp_path)
    assert said.startswith("REPORTED BY THE PIPELINE — by the IaC tool's times, two readings were taken at ")
    assert "2026-10-29T02:29:15Z and 2026-10-29T02:30:17Z, at least 60 seconds apart." in said
    assert "The latest found 1 changed or deleted of the" in said and "the deployment left" in said
    assert "do not cover resources outside the state" in said


def test_verify_says_a_record_without_post_verify_was_not_read_back(deployed: Run, tmp_path: Path) -> None:
    assert _drift_claim(tmp_path) == "NOT READ BACK — the record has no post-verify stage yet"


def _edited_reading(tmp_path: Path, name: str, edit: Callable[[dict[str, Any]], None]) -> str:
    """A copy of a real reading with ``edit`` made to it, as a path."""
    document: dict[str, Any] = json.loads((REFRESH / name).read_bytes())
    edit(document)
    path = tmp_path / f"edited-{name}"
    path.write_text(json.dumps(document), encoding="utf-8")
    return str(path)


def _state_resources(document: dict[str, Any]) -> list[dict[str, Any]]:
    resources: list[dict[str, Any]] = document["prior_state"]["values"]["root_module"]["resources"]
    return resources


@pytest.mark.parametrize(
    ("edit", "says"),
    [
        (lambda document: _state_resources(document).clear(), "does not hold exactly the resources"),
        (
            lambda document: _state_resources(document).remove(
                next(r for r in _state_resources(document) if r["mode"] == "managed")
            ),
            "does not hold exactly the resources",
        ),
        (lambda document: document.update(terraform_version="1.14.1"), "different versions of the IaC tool"),
    ],
    ids=["an empty reading", "a reading of part of the state", "another tool version"],
)
def test_a_second_reading_that_is_not_a_whole_reading_of_this_deployment_is_refused(
    deployed: Run, tmp_path: Path, edit: Callable[[dict[str, Any]], None], says: str
) -> None:
    before = _files(tmp_path)
    second = _edited_reading(tmp_path, QUIET[1], edit)
    code, output = deployed(
        "--stage", "post_verify", "--refresh-plan", str(REFRESH / QUIET[0]), "--refresh-plan", second
    )
    assert code == ExitCode.INVALID_INPUT and says in output, output
    assert _files(tmp_path) == before


def test_a_first_reading_dated_before_the_second_the_apply_ended_in_is_refused(deployed: Run, tmp_path: Path) -> None:
    first = _edited_reading(tmp_path, QUIET[0], lambda document: document.update(timestamp="2026-10-29T02:28:12Z"))
    code, output = deployed(
        "--stage", "post_verify", "--refresh-plan", first, "--refresh-plan", str(REFRESH / QUIET[1])
    )
    assert code == ExitCode.INVALID_INPUT and "before the apply ended" in output, output


def test_a_second_reading_dated_after_this_machine_s_clock_is_refused(
    deployed: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(post_verify_stage, "now_rfc3339_milliseconds", lambda: "2026-10-29T02:29:00.000Z")
    code, output = deployed(*post_verify(*QUIET))
    assert code == ExitCode.INVALID_INPUT and "later than this machine's clock" in output


def test_an_interval_of_zero_counts_as_given_at_another_stage(run: Run) -> None:
    code, output = run(
        "--stage", "plan", "--plan", str(REFRESH / "verified.plan.json"), "--minimum-interval-seconds", "0"
    )
    assert code == ExitCode.USAGE_ERROR and "--minimum-interval-seconds" in output, output


def test_identities_read_back_that_redaction_would_hide_are_refused(deployed: Run, tmp_path: Path) -> None:
    deployed(*post_verify(*DRIFTED))
    check = _record(tmp_path).change.drift_check
    assert check is not None
    secret_shaped = {"unit": "root", "note": "ilt_" + "a" * 20}
    with pytest.raises(InvalidInputError, match="in the second reading name a value"):
        read_back_blocks(check, secret_shaped, policy_from_config(None))


def test_the_state_post_deploy_read_is_accepted_when_nothing_was_postponed(deployed: Run, tmp_path: Path) -> None:
    """A pipeline may always give the state. With nothing postponed, post-verify checks it and reads nothing else."""
    code, output = deployed(*post_verify(*QUIET), "--state", str(REFRESH / "verified.state.json"))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert _record(tmp_path).stages[Stage.POST_VERIFY].resource_redaction is None


def test_a_state_that_names_other_resources_is_refused(deployed: Run, tmp_path: Path) -> None:
    """Post-verify holds --state to the digest post-deploy recorded. A state of other resources is refused."""
    before = _files(tmp_path)
    code, output = deployed(*post_verify(*QUIET), "--state", str(APPLY / "change.state.json"))
    assert code == ExitCode.INVALID_INPUT and "not the state after the apply that the post-deploy stage read" in output
    assert _files(tmp_path) == before


def test_a_run_of_the_cli_s_own_names_no_digest_of_a_reading_or_the_state_anywhere_under_out(
    deployed: Run, tmp_path: Path
) -> None:
    code, output = deployed(*post_verify(*QUIET), "--state", str(REFRESH / "verified.state.json"))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    written = b"".join(path.read_bytes() for path in (tmp_path / "out").rglob("*") if path.is_file())
    given = [REFRESH / name for name in (*QUIET, "verified.state.json")]
    assert not [path.name for path in given if digest(path.read_bytes()).encode() in written]


def test_verify_reports_a_kept_identities_document_that_names_its_state_by_a_digest(
    deployed: Run, tmp_path: Path
) -> None:
    """In a local run, the identities post-verify read name the state by the digest of the state as the
    redaction policy leaves it. A kept copy edited to name it by a keyed digest is a problem `record verify` reports."""
    code, output = deployed(*post_verify(*QUIET))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    unit = _unit(tmp_path)
    kept = unit / "post_verify" / "resource-identities.json"
    document = json.loads(kept.read_bytes())
    document["sources"]["state"].update(digest="hmac-sha256:" + "0" * 64, digest_version="1")
    data = canonical_bytes(document)
    kept.write_bytes(data)
    car = json.loads((unit / "car.json").read_bytes())
    (entry,) = [ref for ref in car["evidence_refs"] if ref["path"].endswith("post_verify/resource-identities.json")]
    entry["digest"], entry["size_bytes"] = digest(data), len(data)
    (unit / "car.json").write_bytes(canonical_bytes(car))
    (problem,) = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert problem.where == f"evidence_refs.{car['evidence_refs'].index(entry)}"
    assert "resource identities document" in problem.message and "by a keyed digest" in problem.message
