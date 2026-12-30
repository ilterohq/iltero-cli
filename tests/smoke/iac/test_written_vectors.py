"""The CLI's writer reproduces, byte for byte, the sample records of the pinned contract that it wrote.

The contract ships sample records (vectors), and the CLI writes these ones:

- a plan stage of five starter assertions, which most other samples are built on;
- a plan stage given scanner reports and the project's own assertions;
- a plan stage whose skipped scanner result relies on an exception in the project's own file;
- a run whose post-verify stage settles a check its plan stage postponed;
- the three stages of an image deployment.

Given the same inputs, the writer must write the same record again, so its canonical digest is the one the contract
lists.

Some inputs are not files. A record names the contract package by its digest, and a sample record cannot hold the
digest of the package that ships it, so the writer is given the contract identity the record names. The run in a
project names the commit it ran at, which a fresh test repository cannot reproduce, so the writer is given that commit
too. The clock is fixed at the times the record names.

A record also names the evaluator that ran: the digest of the pinned binary for its platform, and that platform's
limits. Those differ from one platform to another by design, so each record is reproduced only on the platform it
names.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.opa import EVALUATOR_MEMORY_BYTES, EVALUATOR_TIMEOUT_SECONDS
from iltero_schemas.vectors.paths import VECTORS

from iltero import cli
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage
from iltero.assurance.iac.run.local_exceptions import project_exceptions
from iltero.assurance.iac.run.plan_inputs import PlanStageInputs
from iltero.assurance.iac.run.plan_scanners import RequirementSources
from iltero.assurance.iac.run.plan_stage import assure_plan
from iltero.assurance.iac.run.scanner_check_mappings import project_scanner_check_mapping
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run import attribution
from iltero.assurance.run.attribution import executor_of, scope_of
from iltero.assurance.run.origin import local_origin
from iltero.assurance.run.record import units_file_record
from iltero.assurance.run.stage_scope import stage_scope_of, tool_opened_scope
from iltero.config.schema import BLOCK, POSTPONE
from iltero.config.units import ProjectUnits, Unit
from tests.conftest import (
    CONDITION_STORAGE_ENCRYPTED,
    IAC_STARTER_FILES,
    TERRAFORM,
    TERRAFORM_FIXTURES,
    git_project,
    shipped_file,
)
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.commands.iac.test_iac_check_post_verify import (
    AFTER_THE_READINGS,
    BEFORE_THE_APPLY,
    POST_DEPLOY,
    QUIET,
    REFRESH,
    RIGHT_AFTER_THE_APPLY,
    post_verify,
)
from tests.written_vectors import assert_reproduced, named_contract, on_its_platform, sample_record

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
_VECTORS = Path(str(VECTORS))
_RECORDS = _VECTORS / "records"
_DIGESTS: dict[str, str] = json.loads((_RECORDS / "digests.json").read_text(encoding="utf-8"))
_ASSERTIONS = _VECTORS / "assertions"
_SCANNED = _VECTORS / "scanner_evidence" / "iac" / "local_run_scanned_project"


def test_the_writer_reproduces_the_record_whose_post_verify_settles_a_postponed_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "iac/local_run_postponed_settled.json"
    vector = sample_record(name)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    commit = vector["subject"]["source"]["commit"]["sha"]
    tree = vector["subject"]["project_tree"]["id"]
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: commit)
    # The record names the vector's commit, which this repository does not hold, so its tree is the vector's too.
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: tree)
    project = git_project(tmp_path / "project")
    (project / "assertions" / "output.yaml").write_bytes(
        (_ASSERTIONS / "ACME.IAC.RESOURCE.LOCAL.FILE.ID_SET.yaml").read_bytes()
    )
    monkeypatch.chdir(project)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: RIGHT_AFTER_THE_APPLY)
    monkeypatch.setattr(post_verify_stage, "now_rfc3339_milliseconds", lambda: AFTER_THE_READINGS)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    out = tmp_path / "out"
    for argv in (
        ("--stage", "plan", "--plan", str(REFRESH / "verified.plan.json")),
        POST_DEPLOY,
        (*post_verify(*QUIET), "--state", str(REFRESH / "verified.state.json")),
    ):
        monkeypatch.setattr(
            sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), "iac", "check", *argv, "--out", str(out)]
        )
        assert cli._run() == 0
    assert_reproduced(out / "units" / "root", name, vector)


# The project's own scanner check mapping. Its folder stands for the project, so the record names it payments.json.
_MAPPING = _VECTORS / "scanner_check_mappings" / "iac" / "payments.json"


def _requirement_sources(vector: dict[str, Any]) -> RequirementSources:
    """Where the vector's plan stage says its scanner groups came from. This helper calls the stage directly, without
    the command that reads a project file, so these two fields are taken from the vector and not tested here. The
    command-level test of ``iac check`` tests how the command decides them."""
    scanners = vector["stages"]["plan"]["scanners"]
    if scanners is None:
        return RequirementSources(served=False, command_line=frozenset(), declared_in=None)
    return RequirementSources(
        served=False,
        command_line=frozenset(
            scanner
            for group in scanners["scanner_requirements"]
            if group["source"] == "command_line"
            for scanner in group["any_of"]
        ),
        declared_in=scanners["scanner_requirements_declared_in"],
    )


def _plan_stage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    vector: dict[str, Any],
    *,
    assertion_paths: list[Path],
    scans: tuple[tuple[str, Path], ...],
    mapping: Path | None,
    exceptions: Path | None = None,
    plan: Path = TERRAFORM_FIXTURES / "plan-create.json",
    scanner_requirements: tuple[frozenset[str], ...] = (),
    unit: str = "root",
    units_file: dict[str, Any] | None = None,
    values_known_after_deployment: str = BLOCK,
) -> Path:
    """Run the plan stage of a local run on ``plan``, as the record ``vector`` names it, and return the
    unit's record folder. ``values_known_after_deployment`` is what the stage does with a check of such a value."""
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    # The plan stage observes every event at one time, which the record names.
    (observed_at,) = {event["observed_at"] for event in vector["events"]}
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: observed_at)
    # The assertion index names a file outside the working folder by its name alone. Running from the test's own
    # folder keeps the index the same wherever the contract is installed.
    monkeypatch.chdir(tmp_path)
    state = tmp_path / "state"
    scratch = state / "runs" / "run"
    for level in (state, state / "runs", scratch):
        level.mkdir(mode=0o700)
    inputs = PlanStageInputs(
        plan=plan,
        saved_plan=None,
        iac_tool=TERRAFORM,
        assertion_paths=assertion_paths,
        custom_policy_paths=[],
        policy=policy_from_config(None),
        source=Source.model_validate(vector["subject"]["source"]),
        project_directory=vector["subject"]["project_directory"],
        project_tree=vector["subject"]["project_tree"],
        scope=scope_of("production", None),
        executor=executor_of(),
        unit=unit,
        out_dir=tmp_path / "out",
        scratch=scratch,
        scratch_dir=state,
        opa_path=Path(OVERRIDE) if OVERRIDE else None,
        sandbox=Sandbox(timeout_seconds=EVALUATOR_TIMEOUT_SECONDS, memory_bytes=EVALUATOR_MEMORY_BYTES),
        stages=tool_opened_scope(stage_scope_of(None, "terraform")),
        units_file=units_file,
        origin=local_origin(advisory=False),
        scans=scans,
        scanner_check_mapping=None if mapping is None else project_scanner_check_mapping(mapping, mapping.parent),
        scanner_requirements=scanner_requirements,
        requirement_sources=_requirement_sources(vector),
        scanner_cache=None,
        local_exceptions=None
        if exceptions is None
        else project_exceptions(exceptions, policy_from_config(None), tmp_path),
        values_known_after_deployment=values_known_after_deployment,
    )
    assure_plan(inputs)
    return tmp_path / "out" / "units" / unit


# The starter assertions and the project's own three, which a scanned project's plan stage evaluates.
_SCANNED_PROJECT_ASSERTIONS = [
    *IAC_STARTER_FILES,
    *(_ASSERTIONS / f"ACME.IAC.RESOURCE.AWS.RDS.{check}.yaml" for check in ("NOT_PUBLIC", "DELETION_PROTECTED")),
    _ASSERTIONS / "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED.yaml",
]


def test_the_writer_reproduces_the_record_of_a_scanned_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "iac/local_run_scanned_project.json"
    vector = sample_record(name)
    unit = _plan_stage(
        tmp_path,
        monkeypatch,
        vector,
        assertion_paths=_SCANNED_PROJECT_ASSERTIONS,
        scans=(("checkov", _SCANNED / "checkov_report.json"), ("trivy", _SCANNED / "trivy_report.json")),
        mapping=_MAPPING,
    )
    assert_reproduced(unit, name, vector)


# A Checkov report from a version older than the CLI accepts, and a Trivy report of the same plan.
_OLDER_CHECKOV = _VECTORS / "scanner_evidence" / "iac" / "local_run_scanned_project_required" / "checkov_report.json"
_TRIVY = _VECTORS / "scanner_evidence" / "iac" / "local_run_scanned_project_required" / "trivy_report.json"


def test_the_writer_reproduces_the_record_of_a_scanned_project_that_requires_a_scanner_it_cannot_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The project requires Checkov, and the Checkov report given is from a version the CLI does not accept."""
    name = "iac/local_run_scanned_project_required.json"
    vector = sample_record(name)
    unit = _plan_stage(
        tmp_path,
        monkeypatch,
        vector,
        assertion_paths=_SCANNED_PROJECT_ASSERTIONS,
        scans=(("checkov", _OLDER_CHECKOV), ("trivy", _TRIVY)),
        mapping=_MAPPING,
        scanner_requirements=(frozenset({"checkov"}),),
    )
    assert_reproduced(unit, name, vector)


# The id of one result in the Trivy report. The plan below gives a bucket a tag the plan marks sensitive, with this id
# as its value, so the CLI hides the id in the kept report.
_REUSED_RESULT_ID = "AWS-0028"
_TAGGED_BUCKET = "aws_s3_bucket.logs"


def _plan_with_a_sensitive_tag(target: Path) -> Path:
    """A copy of the real plan in which the logs bucket has a sensitive tag whose value is a Trivy result's id."""
    plan = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    (change,) = (each["change"] for each in plan["resource_changes"] if each["address"] == _TAGGED_BUCKET)
    change["after"]["tags"]["note"] = _REUSED_RESULT_ID
    change["after_sensitive"]["tags"] = {"note": True}
    resources = plan["configuration"]["root_module"]["resources"]
    (declared,) = (each for each in resources if each["address"] == _TAGGED_BUCKET)
    declared["expressions"]["tags"]["constant_value"]["note"] = _REUSED_RESULT_ID
    target.write_text(json.dumps(plan), encoding="utf-8")
    return target


def test_the_writer_reproduces_the_record_of_a_scanned_project_whose_report_quotes_a_sensitive_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The CLI hides the Trivy result's id in the report it keeps, so that result cannot be read."""
    name = "iac/local_run_scanned_redacted_result.json"
    vector = sample_record(name)
    unit = _plan_stage(
        tmp_path,
        monkeypatch,
        vector,
        assertion_paths=_SCANNED_PROJECT_ASSERTIONS,
        scans=(("checkov", _OLDER_CHECKOV), ("trivy", _TRIVY)),
        mapping=_MAPPING,
        plan=_plan_with_a_sensitive_tag(tmp_path / "plan.json"),
    )
    assert_reproduced(unit, name, vector)


# The real capture of a Checkov run that skipped a check on a database, and the project exceptions file that the
# sample record iac/local_run_suppressed_with_exception.json keeps. The skipped result relies on the file's one
# exception.
_SKIPPED_REPORT = _VECTORS / "scanner_reports" / "iac" / "rds_skipped_checkov.json"
_SUPPRESSED = _VECTORS / "scanner_evidence" / "iac" / "local_run_suppressed_with_exception"


def test_the_writer_reproduces_the_record_of_a_run_that_relied_on_a_project_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "iac/local_run_suppressed_with_exception.json"
    vector = sample_record(name)
    # The record names the file by its path in the project.
    shutil.copyfile(_SUPPRESSED / "local-exceptions.yaml", tmp_path / "exceptions.yaml")
    unit = _plan_stage(
        tmp_path,
        monkeypatch,
        vector,
        assertion_paths=[CONDITION_STORAGE_ENCRYPTED, *IAC_STARTER_FILES],
        scans=(("checkov", _SKIPPED_REPORT),),
        mapping=None,
        exceptions=tmp_path / "exceptions.yaml",
        plan=TERRAFORM_FIXTURES / "plan-rds-skip-comment.json",
    )
    assert_reproduced(unit, name, vector)


# The starter assertions the plan stage of the sample local run evaluates. Its storage encryption check is the
# project's own copy, which reads the plan itself. The sample lists the project's copy first, as its id sorts first.
_LOCAL_RUN_ASSERTIONS = (
    "RDS.BACKUPS_KEPT_7_DAYS",
    "RDS.NOT_PUBLIC",
    "RDS.PRODUCTION_INSTANCE_CLASS",
    "S3.PUBLIC_ACCESS_BLOCKED",
)


def _local_run_paths() -> list[Path]:
    return [
        CONDITION_STORAGE_ENCRYPTED,
        *(shipped_file(f"ILT.IAC.RESOURCE.AWS.{each}.yaml") for each in _LOCAL_RUN_ASSERTIONS),
    ]


def test_the_writer_reproduces_the_record_of_a_local_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The sample record most other cases are built on: five starter assertions over the plan, no scanner."""
    name = "iac/local_run.json"
    vector = sample_record(name)
    paths = _local_run_paths()
    unit = _plan_stage(tmp_path, monkeypatch, vector, assertion_paths=paths, scans=(), mapping=None)
    assert_reproduced(unit, name, vector)


def test_the_writer_reproduces_the_record_of_a_local_run_updating_sensitive_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real plan that updates one resource in place. Two of its values are sensitive and hidden on both sides of
    the change: one is rotated and one is kept, so the plan stage's redaction report says one changed and one did
    not."""
    name = "iac/local_run_updating_sensitive_values.json"
    vector = sample_record(name)
    plan = TERRAFORM_FIXTURES / "plan-update-sensitive.json"
    unit = _plan_stage(
        tmp_path, monkeypatch, vector, assertion_paths=_SHIPPED_LOCAL_RUN_PATHS, scans=(), mapping=None, plan=plan
    )
    assert_reproduced(unit, name, vector)


_LOCAL_RUN_PATHS = _local_run_paths()
# The same five checks as the shipped starters have them, the storage encryption check decided by a scanner alone.
_SHIPPED_LOCAL_RUN_PATHS = [
    shipped_file(f"ILT.IAC.RESOURCE.AWS.{each}.yaml")
    for each in (
        "RDS.BACKUPS_KEPT_7_DAYS",
        "RDS.NOT_PUBLIC",
        "RDS.PRODUCTION_INSTANCE_CLASS",
        "RDS.STORAGE_ENCRYPTED",
        "S3.PUBLIC_ACCESS_BLOCKED",
    )
]


def test_the_writer_reproduces_the_record_of_a_local_run_that_postpones_storage_encryption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real plan of a database whose storage encryption is known only once the key it uses exists. The plan stage
    postpones the storage encryption check, and the database's three days of backups fail the backup check."""
    name = "iac/local_run_postponed_storage_encryption.json"
    vector = sample_record(name)
    plan = TERRAFORM_FIXTURES / "plan-rds-storage-encrypted-unknown.json"
    (database,) = [
        change for change in json.loads(plan.read_bytes())["resource_changes"] if change["type"] == "aws_db_instance"
    ]
    assert database["change"]["after_unknown"]["storage_encrypted"] is True
    unit = _plan_stage(
        tmp_path,
        monkeypatch,
        vector,
        # The record lists the kept assertion files in the order they are given here.
        assertion_paths=[CONDITION_STORAGE_ENCRYPTED, *_SHIPPED_LOCAL_RUN_PATHS],
        scans=(),
        mapping=None,
        plan=plan,
        values_known_after_deployment=POSTPONE,
    )
    assert json.loads((unit / "car.json").read_bytes())["stages"]["plan"]["postponed_checks"]
    assert_reproduced(unit, name, vector)


def test_the_writer_reproduces_the_record_of_a_local_run_that_postpones_a_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plan stage of the run above alone. The file's id is known only after the deployment, so the project's check
    of it is postponed rather than blocked on."""
    name = "iac/local_run_postponed.json"
    vector = sample_record(name)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    commit = vector["subject"]["source"]["commit"]["sha"]
    tree = vector["subject"]["project_tree"]["id"]
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: commit)
    # The record names the vector's commit, which this repository does not hold, so its tree is the vector's too.
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: tree)
    project = git_project(tmp_path / "project")
    (project / "assertions" / "output.yaml").write_bytes(
        (_ASSERTIONS / "ACME.IAC.RESOURCE.LOCAL.FILE.ID_SET.yaml").read_bytes()
    )
    monkeypatch.chdir(project)
    observed_at = vector["stages"]["plan"]["observed_at"]
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: observed_at)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    out = tmp_path / "out"
    argv = ("--stage", "plan", "--plan", str(REFRESH / "verified.plan.json"), "--out", str(out))
    monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), "iac", "check", *argv])
    assert cli._run() == 0
    assert_reproduced(out / "units" / "root", name, vector)


# The units a project declares in its units file: the app depends on the network.
_UNITS = [
    {"name": "network", "depends_on": [], "working_directory": "network"},
    {"name": "app", "depends_on": ["network"], "working_directory": "app"},
]
# The units file's bytes, whose digest the record names.
_UNITS_FILE = {"version": 1, "units": _UNITS}


def test_the_writer_reproduces_the_record_of_one_unit_of_a_project_that_declares_its_units(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "iac/local_run_declared_units.json"
    vector = sample_record(name)
    data = json.dumps(_UNITS_FILE, indent=2).encode("utf-8") + b"\n"
    declared = tuple(Unit(each["name"], tuple(each["depends_on"]), each["working_directory"]) for each in _UNITS)
    units = ProjectUnits(declared, "sha256:" + hashlib.sha256(data).hexdigest())
    unit = _plan_stage(
        tmp_path,
        monkeypatch,
        vector,
        assertion_paths=_LOCAL_RUN_PATHS,
        scans=(),
        mapping=None,
        unit="app",
        units_file=units_file_record(units),
    )
    assert_reproduced(unit, name, vector)


def test_the_writer_reproduces_the_record_of_a_local_run_given_scanner_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The five starters, a Checkov and a Trivy report, and the project's own scanner check mapping."""
    name = "iac/local_run_scanned.json"
    vector = sample_record(name)
    unit = _plan_stage(
        tmp_path,
        monkeypatch,
        vector,
        assertion_paths=_SHIPPED_LOCAL_RUN_PATHS,
        scans=(("checkov", _OLDER_CHECKOV), ("trivy", _TRIVY)),
        mapping=_MAPPING,
    )
    assert_reproduced(unit, name, vector)


def test_the_writer_reproduces_the_record_of_a_local_run_that_requires_a_scanner_it_was_not_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The project requires Checkov and Trivy, and only a Checkov report is given."""
    name = "iac/local_run_scanner_required.json"
    vector = sample_record(name)
    unit = _plan_stage(
        tmp_path,
        monkeypatch,
        vector,
        assertion_paths=_SHIPPED_LOCAL_RUN_PATHS,
        scans=(("checkov", _OLDER_CHECKOV),),
        mapping=None,
        scanner_requirements=(frozenset({"checkov"}), frozenset({"trivy"})),
    )
    assert_reproduced(unit, name, vector)
