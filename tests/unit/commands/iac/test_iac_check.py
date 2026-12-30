"""``iltero iac check --stage plan`` without an evaluator: the record is still written and the gate still fails."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.display import DISPLAY_WORDS

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.run import plan_stage
from iltero.core.exit_codes import ExitCode
from iltero.version import __version__
from tests.conftest import TERRAFORM_FIXTURES, git_project
from tests.signing_keys_helper import signing_keys_source

# The redacted plan the plan stage cut every input from, kept under the stage's folder by its digest.
FACTS = "units/root/plan/sha256-"

PLAN = TERRAFORM_FIXTURES / "plan-create.json"
STARTERS = (
    "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
    "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED",
    "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED",
)
Capture = pytest.CaptureFixture[str]
Assure = Callable[..., tuple[int, str]]


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A committed project as the working directory, with no evaluator available."""
    root = git_project(tmp_path / "project", *STARTERS)
    monkeypatch.chdir(root)
    monkeypatch.setattr(plan_stage, "resolve_opa", lambda override: None)
    return root


@pytest.fixture
def assure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> Assure:
    """Run the real entry point (errors become exit codes there): ``iac check --stage plan`` into ``tmp_path/out``."""

    def _assure(*extra: str) -> tuple[int, str]:
        given = [a for a in extra if a != "--plan"]
        plan = extra[extra.index("--plan") + 1] if "--plan" in extra else str(PLAN)
        given = [a for a in given if a != plan]
        argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", plan]
        argv += ["--out", str(tmp_path / "out"), *given]
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _assure


def test_without_an_evaluator_every_check_is_recorded_as_not_evaluated_and_the_gate_fails(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    code, output = assure()
    assert code == ExitCode.COVERAGE_GAP, output
    out = tmp_path / "out"
    car = json.loads((out / "units" / "root" / "car.json").read_bytes())
    assert car["run"]["opened_by"] == "local" and car["unit"] == "root"
    assert car["subject"]["project_directory"] == "."
    # With no evaluator, every check is counted under no evaluator, and the record's counts are its stage's.
    not_run = {**dict.fromkeys(car["coverage"]["status_counts"], 0), "not_evaluated": 2}
    assert car["stages"]["plan"]["coverage"]["evaluator_status_counts"] == {"none": not_run}
    assert car["coverage"]["evaluator_status_counts"] == {"none": not_run}
    # The record's verdict is its one stage's, and names it; the stage's own verdict follows from its counts.
    incomplete = {"value": "incomplete", "reason": "not_evaluated"}
    assert car["verdict"] == {**incomplete, "computed_from": "stage_precedence", "stage": "plan"}
    assert car["stages"]["plan"]["verdict"] == {**incomplete, "computed_from": "status_counts", "stage": None}
    assert car["evidence_status"] == {
        "value": "has_gaps",
        "reasons": [
            {
                "reason": "required_checks_not_evaluated",
                "stage": "plan",
                "detail": "2 of 2 required checks were not evaluated",
            }
        ],
    }
    assert car["coverage"]["status_counts"] == {
        "pass": 0,
        "fail": 0,
        "unknown": 0,
        "not_applicable": 0,
        "not_evaluated": 2,
        "error": 0,
    }
    assert car["coverage"]["assertions_required"]["value"] == 2  # the pre-deploy assertion is not this stage's
    # A local run cannot know whether the environment is production, so the record holds the marker.
    assert car["subject"]["environment"]["production"] == {"__unknown": True, "reason": "not_supplied_by_the_server"}
    assert car["subject"]["environment"]["name"] == "production" and car["subject"]["source"]["ref"]["name"] == "main"
    events = json.loads((out / "units" / "root" / "plan" / "events.json").read_bytes())["events"]
    assert {e["evaluation"]["status_reason"] for e in events} == {"evaluator_unavailable"}
    assert all(e["provenance"]["evaluator"] is None and e["provenance"]["input_digest"] for e in events)
    assert (out / "units" / "root" / "plan" / "stage.json").exists()
    assert (out / "units" / "root" / "plan" / "summary.json").exists()
    contexts = list((out / "units" / "root" / "plan" / "contexts").iterdir())
    assert {p.name for p in contexts} == {e["provenance"]["input_digest"].replace(":", "-", 1) for e in events}
    run = json.loads((out / "run.json").read_bytes())
    assert run["exit_codes"] == {"plan": 6}
    assert run["units"]["root"]["stages"]["plan"] == {"exit_code": 6, "enforcement_mode": "enforcing"}
    assert run["units"]["root"]["content_digest"] == car["change"]["plan"]["digest"]


def test_an_assertion_targeting_nothing_still_produces_a_record_without_an_evaluator(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    """The case both promises meet: no evaluator, and no assertion with a subject in the plan.

    An assertion that found nothing in scope had no check to make, so it made all of them. The checks are met and the
    step passes. The evidence has gaps, because the verdict says nothing about any resource, and the output says so.
    """
    plan = TERRAFORM_FIXTURES / "plan-move.json"  # no aws resources at all
    code, output = assure("--plan", str(plan))
    assert code == ExitCode.OK, output
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    assert car["coverage"]["status_counts"]["not_applicable"] == 2
    assert car["coverage"]["subjects_evaluated"] == 0 and car["coverage"]["assertions_evaluated"] == 2
    assert car["verdict"]["value"] == "met"
    (gap,) = car["evidence_status"]["reasons"]
    assert (gap["reason"], gap["detail"]) == (
        "no_resource_in_scope_for_any_check",
        "no required assertion had a subject in scope",
    )
    text = " ".join(output.split())
    met = DISPLAY_WORDS.verdicts["met"]
    assert f"{met.word}. {met.sentence.text} The step passes, but the evidence has gaps." in text
    assert "The evidence has gaps: No required assertion had a subject in scope." in text
    events = json.loads((tmp_path / "out" / "units" / "root" / "plan" / "events.json").read_bytes())["events"]
    assert {e["evaluation"]["status_reason"] for e in events} == {"no_subject_in_scope"}
    assert all(e["provenance"]["evaluator"] is None for e in events)


def test_every_retained_file_is_in_the_evidence_register_with_its_digest(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    assure()
    out = tmp_path / "out"
    car = json.loads((out / "units" / "root" / "car.json").read_bytes())
    refs = {ref["path"]: ref for ref in car["evidence_refs"]}
    unit = out / "units" / "root"
    retained = {p.relative_to(out).as_posix() for p in unit.rglob("*") if p.is_file()}
    records = {
        "units/root/car.json",
        "units/root/unit.json",
        "units/root/plan/summary.json",
        "units/root/plan/stage.json",
    }
    assert set(refs) == retained - records
    for path, ref in refs.items():
        data = (out / path).read_bytes()
        assert ref["size_bytes"] == len(data) and ref["digest"].startswith("sha256:")


def test_a_record_names_the_running_cli_version_as_the_collector_of_its_files(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    assure()
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    versions = {ref["collector"]["version"] for ref in car["evidence_refs"] if ref["collector"]["tool"] == "iltero"}
    assert versions == {__version__}


def test_every_redacted_file_names_the_stage_s_redaction_policy_and_no_other_file_names_one(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    assure()
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    policy = car["stages"]["plan"]["redaction"]["policy"]
    named = {ref["path"]: ref["redaction_policy"] for ref in car["evidence_refs"]}
    redacted = {path for path in named if "/artifacts/" in path or "/contexts/" in path or path.startswith(FACTS)}
    assert redacted and all(named[path] == policy for path in redacted)
    assert all(named[path] is None for path in set(named) - redacted)


def test_the_record_keeps_the_redaction_policy_it_names(project: Path, tmp_path: Path, assure: Assure) -> None:
    """A reader can see what the policy hides and recompute the digest every stage and redacted file names."""
    assure()
    unit = tmp_path / "out" / "units" / "root"
    car = json.loads((unit / "car.json").read_bytes())
    kept = unit / "plan" / "redaction-policy.json"
    named = car["stages"]["plan"]["redaction"]["policy"]["digest"]
    assert "sha256:" + hashlib.sha256(kept.read_bytes()).hexdigest() == named
    ref = next(ref for ref in car["evidence_refs"] if ref["path"] == "units/root/plan/redaction-policy.json")
    assert ref["digest"] == named and ref["redaction_policy"] is None


def test_nothing_is_written_under_the_working_directory_or_left_in_state(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    before = {p for p in project.rglob("*") if ".git" not in p.parts}
    assure()
    after = {p for p in project.rglob("*") if ".git" not in p.parts}
    assert after == before
    assert not list((tmp_path / "state" / "runs").iterdir())


def test_keep_state_leaves_the_scratch_in_place(project: Path, tmp_path: Path, assure: Assure) -> None:
    assure("--keep-scratch")
    assert list((tmp_path / "state" / "runs").iterdir())


def test_a_second_unit_joins_the_same_run(project: Path, tmp_path: Path, assure: Assure) -> None:
    assure()
    code, _ = assure("--unit", "network")
    assert code == ExitCode.COVERAGE_GAP
    run = json.loads((tmp_path / "out" / "run.json").read_bytes())
    assert set(run["units"]) == {"root", "network"}
    network = json.loads((tmp_path / "out" / "units" / "network" / "car.json").read_bytes())
    root = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    assert network["run"] == root["run"] and network["metadata"]["uuid"] != root["metadata"]["uuid"]


def test_advisory_never_waives_a_coverage_gap(project: Path, tmp_path: Path, assure: Assure) -> None:
    code, _ = assure("--advisory")
    assert code == ExitCode.COVERAGE_GAP
    run = json.loads((tmp_path / "out" / "run.json").read_bytes())
    assert run["units"]["root"]["stages"]["plan"] == {"exit_code": 6, "enforcement_mode": "advisory"}


def test_an_environment_flag_overrides_the_project_rule(project: Path, tmp_path: Path, assure: Assure) -> None:
    config = project / ".iltero" / "config.yml"
    rule = "  production: {git_ref: {type: branch, name: main}}"
    text = config.read_text(encoding="utf-8")
    config.write_text(
        text.replace(rule, rule + "\n  staging: {git_ref: {type: branch, name: staging}}"), encoding="utf-8"
    )
    assure("--environment", "staging")
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    assert car["subject"]["environment"]["name"] == "staging"


def test_an_environment_flag_the_project_does_not_declare_is_refused_and_writes_nothing(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    code, output = assure("--environment", "prodution")
    assert code == ExitCode.USAGE_ERROR and "It declares: production" in output
    assert not (tmp_path / "out").exists()


def test_a_branch_that_maps_to_several_environments_needs_the_environment_named(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    config = project / ".iltero" / "config.yml"
    rule = "  production: {git_ref: {type: branch, name: main}}"
    text = config.read_text(encoding="utf-8")
    config.write_text(text.replace(rule, "  staging: {git_ref: {type: branch, name: main}}\n" + rule), encoding="utf-8")
    code, output = assure()
    assert code == ExitCode.USAGE_ERROR and "several environments: staging, production" in output
    assert not (tmp_path / "out").exists()
    code, output = assure("--environment", "staging")
    assert code != ExitCode.USAGE_ERROR, output
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    assert car["subject"]["environment"]["name"] == "staging"


def test_no_environment_is_an_attribution_failure_and_writes_nothing(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    (project / ".iltero" / "config.yml").write_text(
        (project / ".iltero" / "config.yml").read_text(encoding="utf-8").replace("name: main", "name: release"),
        encoding="utf-8",
    )
    code, output = assure()
    assert code == ExitCode.SOURCE_NOT_IDENTIFIED and "cannot tell the environment" in output
    assert not (tmp_path / "out").exists()


def test_a_missing_plan_is_invalid_input(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan"]
    argv += ["--plan", str(tmp_path / "missing.json"), "--out", str(tmp_path / "out")]
    monkeypatch.setattr(sys, "argv", ["iltero", *argv])
    assert cli._run() == ExitCode.INVALID_INPUT


@pytest.mark.parametrize(
    ("option", "named"),
    [
        (("--apply-log", "a.ndjson"), "--apply-log"),
        (("--state", "s.json"), "--state"),
        (("--refresh-plan", "r.json"), "--refresh-plan"),
        (("--minimum-interval-seconds", "60"), "--minimum-interval-seconds"),
        (("--no-fail-on-difference",), "--fail-on-difference/--no-fail-on-difference"),
    ],
    ids=["apply-log", "state", "refresh-plan", "minimum-interval-seconds", "no-fail-on-difference"],
)
def test_an_option_of_a_later_stage_is_refused_and_nothing_is_written(
    project: Path, tmp_path: Path, assure: Assure, option: tuple[str, ...], named: str
) -> None:
    code, output = assure(*option)
    assert code == ExitCode.USAGE_ERROR and f"The plan stage does not accept {named}" in output
    assert not (tmp_path / "out").exists()


def test_without_a_project_the_assertions_must_be_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, assure: Assure
) -> None:
    root = git_project(tmp_path / "project", *STARTERS)
    (root / ".iltero" / "config.yml").unlink()
    monkeypatch.chdir(root)
    monkeypatch.setattr(plan_stage, "resolve_opa", lambda override: None)
    code, output = assure("--environment", "production")
    assert code == ExitCode.USAGE_ERROR and "no assertions" in output
    code, _ = assure("--environment", "production", "--assertions", str(root / "assertions"))
    assert code == ExitCode.COVERAGE_GAP


def test_an_invalid_assertion_file_is_invalid_input(project: Path, tmp_path: Path, assure: Assure) -> None:
    (project / "assertions" / "broken.yaml").write_text("apiVersion: iltero.com/v1\nkind: Nope\n", encoding="utf-8")
    code, output = assure()
    assert code == ExitCode.INVALID_INPUT and "broken.yaml" in output


def test_a_project_that_lists_its_units_refuses_an_unlisted_unit_before_any_work(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    (project / "units" / "network").mkdir(parents=True)
    units = {"version": 1, "units": [{"name": "network", "depends_on": [], "working_directory": "units/network"}]}
    (project / ".iltero" / "units.json").write_text(json.dumps(units), encoding="utf-8")
    for given in ((), ("--unit", "compute")):
        code, output = assure(*given)
        assert code == ExitCode.USAGE_ERROR and "Pass --unit with one of: network" in output, output
    assert not (tmp_path / "out").exists()
    code, output = assure("--unit", "network")
    assert code == ExitCode.COVERAGE_GAP, output
    run = json.loads((tmp_path / "out" / "run.json").read_bytes())
    data = (project / ".iltero" / "units.json").read_bytes()
    assert run["units_file"] == {
        "path": ".iltero/units.json",
        "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
        # The unit's directory is named as a record names it, relative to the project.
        "units": [{"name": "network", "directory": "units/network", "depends_on": []}],
    }
    car = json.loads((tmp_path / "out" / "units" / "network" / "car.json").read_bytes())
    assert car["units_file"] == run["units_file"]


LINKED = (
    "platform:\n"
    "  api_url: https://api.example.test/v1\n"
    "  organization_id: 0f6e4c3a-1b2c-4d5e-8f90-abcdef123456\n"
    "  stack_id: 0f6e4c3a-1b2c-4d5e-8f90-abcdef123457\n"
)


@pytest.mark.parametrize(("starter", "expected"), [("false", ExitCode.USAGE_ERROR), ("true", ExitCode.COVERAGE_GAP)])
def test_a_linked_project_s_local_run_checks_the_starter_assertions_only_when_asked(
    project: Path, tmp_path: Path, assure: Assure, starter: str, expected: ExitCode
) -> None:
    """A pull-request preview of a generated stack has no rules of its own and no server.

    It runs with ``--local``, outside CI: the root fixture clears every CI variable.
    """
    config = project / ".iltero" / "config.yml"
    text = config.read_text(encoding="utf-8").replace("  paths: [./assertions]\n", "  paths: []\n")
    config.write_text(
        text.replace("  include_starter_assertions: false\n", f"  include_starter_assertions: {starter}\n") + LINKED,
        encoding="utf-8",
    )
    code, output = assure("--local")
    assert code == expected, output
    if starter == "true":
        car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
        assert "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED" in {event["assertion"]["id"] for event in car["events"]}


@pytest.mark.parametrize(
    ("extra", "what"),
    [
        (("--upload",), "--upload"),
    ],
)
def test_an_unlinked_project_refuses_what_needs_a_server_before_any_work(
    project: Path, tmp_path: Path, assure: Assure, extra: tuple[str, ...], what: str
) -> None:
    code, output = assure(*extra)
    assert (
        code == ExitCode.USAGE_ERROR and f"{what} requires a server" in output and "has no platform section" in output
    ), output
    assert not (tmp_path / "out").exists()


def test_local_in_an_unlinked_project_is_accepted(project: Path, tmp_path: Path, assure: Assure) -> None:
    """Such a project's checks are all local, so ``--local`` changes nothing and warns of nothing."""
    code, output = assure("--local")
    assert code == ExitCode.COVERAGE_GAP, output
    assert "This is a local check" not in output
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    assert car["run"]["opened_by"] == "local"


@pytest.mark.parametrize("keys_file", ["missing.json", "garbage.json"])
def test_a_local_run_never_reads_the_signing_keys_file(
    keys_file: str, project: Path, tmp_path: Path, assure: Assure, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local run checks no bundle a server signed, so a signing keys file that cannot be read never stops it."""
    (tmp_path / "garbage.json").write_bytes(b"not json")
    monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", str(tmp_path / keys_file))
    code, output = assure()
    assert code == ExitCode.COVERAGE_GAP, output


def test_an_unlinked_project_checks_the_starter_plan_assertions_and_the_record_leaves_out_the_pre_deploy_stage(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    """Without a server there is no pre-deploy stage, so the starter set's pre-deploy checks are not run. The record
    says so, and no note does, because no assertion of the project's own is left out."""
    config = project / ".iltero" / "config.yml"
    text = config.read_text(encoding="utf-8").replace(
        "  include_starter_assertions: false\n", "  include_starter_assertions: true\n"
    )
    config.write_text(text.replace("  paths: [./assertions]\n", "  paths: []\n"), encoding="utf-8")
    code, output = assure()
    assert code == ExitCode.COVERAGE_GAP, output
    assert "Iltero Platform" not in " ".join(output.split())
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    ids = {event["assertion"]["id"] for event in car["events"]}
    assert "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED" in ids and not any(".CHANGE." in i for i in ids)
    left_out = {"stage": "pre_deploy", "reason": "needs_the_server", "declared_in": None}
    assert left_out in car["out_of_scope"]


@pytest.mark.parametrize(("advisory", "mode"), [((), "enforcing"), (("--advisory",), "advisory")])
def test_the_plan_stage_records_the_mode_its_gate_ran_in(
    project: Path, tmp_path: Path, assure: Assure, advisory: tuple[str, ...], mode: str
) -> None:
    assure(*advisory)
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    assert car["stages"]["plan"]["enforcement_mode"] == mode


def test_a_plan_that_does_not_report_its_flags_gives_a_record_that_says_so(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    """Some Terraform versions write no ``complete``, ``applyable`` or version: the record holds the marker."""
    document = json.loads(PLAN.read_bytes())
    for flag in ("complete", "applyable", "terraform_version"):
        del document[flag]
    plan = tmp_path / "plan-without-flags.json"
    plan.write_text(json.dumps(document), encoding="utf-8")
    code, output = assure("--plan", str(plan))
    assert code == ExitCode.COVERAGE_GAP, output
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    marker = {"__unknown": True, "reason": "not_reported_by_tool"}
    assert [car["change"]["plan"][flag] for flag in ("complete", "applyable", "tool_version")] == [marker] * 3
    flag_gaps = [{"kind": "plan_incomplete", "value": marker}, {"kind": "plan_not_applyable", "value": marker}]
    assert car["stages"]["plan"]["coverage"]["gaps"][:2] == [{**gap, "stage": None} for gap in flag_gaps]
    assert car["coverage"]["gaps"][:2] == [{**gap, "stage": "plan"} for gap in flag_gaps]
    # A plan that does not say it is complete leaves gaps in its stage's evidence, and so in the record's.
    plan_gap = {"reason": "plan_not_complete", "detail": "the plan does not say it is complete"}
    assert {"stage": None, **plan_gap} in car["stages"]["plan"]["evidence_status"]["reasons"]
    assert {"stage": "plan", **plan_gap} in car["evidence_status"]["reasons"]
    claims = {
        claim.key: claim.value
        for claim in verify_record(
            load_record(tmp_path / "out" / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).claims
    }
    cause = "at the plan stage, the plan does not say it is complete"
    assert f"{cause} (plan_not_complete)" in claims["evidence_status"]
    assert claims["evidence_status"].startswith("HAS GAPS — ")


def test_with_format_json_stdout_carries_one_object_with_the_result_and_the_exit_code(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", str(PLAN)]
    monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out"), "--format", "json"])
    code = cli._run()
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert code == ExitCode.COVERAGE_GAP == document["exit_code"]
    assert (document["stage"], document["unit"], document["outcome"]) == ("plan", "root", "incomplete")
    assert document["verdict"]["value"] == "incomplete" and document["evidence_status"]["value"] == "has_gaps"
    assert document["record"] == str(tmp_path / "out" / "units" / "root" / "car.json")
    assert Path(document["summary"]).name == "summary.json"
    # Neither the store nor the upload was asked for.
    assert (document["store"], document["upload"]) == (None, None)


def test_the_text_result_names_the_verdict_the_step_and_the_record(project: Path, assure: Assure) -> None:
    code, output = assure()
    assert code == ExitCode.COVERAGE_GAP
    incomplete = DISPLAY_WORDS.verdicts["incomplete"]
    assert f"{incomplete.word}. {incomplete.reasons['not_evaluated'].text} The step fails." in output
    assert "  2 checks: 2 not run." in output
    assert "Record: " in output and "exit code" not in output.lower()


def test_a_project_that_names_no_iac_tool_is_refused_and_nothing_is_written(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    """A project that checks only images has no iac_tool. An IaC check there is a mistake, said before anything
    runs."""
    config = project / ".iltero" / "config.yml"
    config.write_text(config.read_text(encoding="utf-8").replace("iac_tool: terraform\n", ""), encoding="utf-8")
    code, output = assure()
    assert code == ExitCode.USAGE_ERROR and "The project names no infrastructure-as-code (IaC) tool" in output
    assert not (tmp_path / "out").exists()


def test_a_stage_with_no_rule_writes_its_record_and_never_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, assure: Assure
) -> None:
    """The project's only assertion is checked before the deployment, so the plan stage has nothing to evaluate."""
    monkeypatch.chdir(git_project(tmp_path / "project", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"))
    code, output = assure()
    assert code == ExitCode.COVERAGE_GAP, output
    stage = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())["stages"]["plan"]
    assert stage["execution"]["reason"] == "no_assertion_required" and stage["execution"]["evaluator"] is None
    assert stage["coverage"]["assertions_required"]["value"] == 0 and stage["verdict"]["value"] == "met"
    summary = json.loads((tmp_path / "out" / "units" / "root" / "plan" / "summary.json").read_bytes())
    assert (summary["outcome"], summary["exit_code"]) == ("nothing_required", 6)
    # No assertion applied, so no subject in scope was evaluated, and the summary says so.
    assert summary["subjects_evaluated"] == stage["coverage"]["subjects_evaluated"] == 0
    # The record holds up although nothing was evaluated.
    assert (
        verify_record(
            load_record(tmp_path / "out" / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_a_project_in_a_folder_of_its_repository_names_that_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, assure: Assure
) -> None:
    """A repository may hold one project for each stack. The record names the project's folder in the repository."""
    monkeypatch.chdir(git_project(tmp_path / "repo", *STARTERS, folder="infra/payments"))
    code, output = assure()
    assert code == ExitCode.COVERAGE_GAP, output
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    assert car["subject"]["project_directory"] == "infra/payments"
    # The project folder's own files are named by git's tree of the folder at the commit.
    tree = subprocess.run(
        ["git", "rev-parse", "HEAD:infra/payments"], cwd=tmp_path / "repo", capture_output=True, text=True, check=True
    )
    assert car["subject"]["project_tree"] == {"id": tree.stdout.strip()}
    assert (
        verify_record(
            load_record(tmp_path / "out" / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_a_check_in_a_project_without_a_link_warns_only_when_the_job_names_a_server(
    project: Path, tmp_path: Path, assure: Assure, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ILTERO_API_URL", raising=False)
    _, output = assure()
    assert "not linked" not in output and "local run" not in output
    summary = json.loads((tmp_path / "out" / "units" / "root" / "plan" / "summary.json").read_bytes())
    assert f"Environment: {summary['environment']} (named by this project, not verified)" in output
    monkeypatch.setenv("ILTERO_API_URL", "https://iltero.example.com/v1")
    _, output = assure("--unit", "other")
    assert "ILTERO_API_URL names a server, but this check does not use it" in " ".join(output.split())
