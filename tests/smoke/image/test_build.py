"""``iltero image check --stage plan`` end to end, with the real pinned evaluator, on a real build's files.

The build pushed an image for two platforms, with a metadata file, an attestation, a test report and a scan
report. The checks that a test report and a scan report were given pass. The check that the image was built from
the commit the CI job ran on is not decided: the build was of a local folder, so its build tool names no commit,
and only the server verifies the CI job's commit. The record verifies and replays.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.assertions import BUILT_FROM_RUN_COMMIT_ID, SIGNED_FOR_RUN_ID
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.canonical import digest as digest_of_bytes
from iltero_schemas.change_types.image.vulnerability_scan_problems import OTHER_FINDINGS_PART

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.session import replay_record
from iltero.assurance.car.verified import verify_record
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project, own, rewrite_record
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.commands.image.test_image_check import BUILD, STARTERS

# The starter that fails while no platform image of the build is scanned.
ALL_PLATFORMS_SCANNED_AT_BUILD = "ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD"

pytestmark = requires_opa
Run = Callable[..., int]


@pytest.fixture(params=[()], ids=["the starters"])
def starters(request: pytest.FixtureRequest) -> tuple[str, ...]:
    """Assertions the project adds to the usual starters."""
    added: tuple[str, ...] = request.param
    return added


@pytest.fixture
def run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], starters: tuple[str, ...]
) -> Run:
    project = git_project(tmp_path / "project", *STARTERS, *starters)
    monkeypatch.chdir(project)
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _run(*extra: str) -> int:
        argv = ["--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", "plan", *BUILD]
        monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out"), *extra])
        code = cli._run()
        capsys.readouterr()
        return code

    return _run


def test_the_commit_check_is_not_decided_the_scan_check_fails_and_the_others_pass(run: Run, tmp_path: Path) -> None:
    assert run() == ExitCode.ASSERTION_FAILED
    car = load_record(tmp_path / "out" / "units" / "root").car
    found = {event.assertion.id: (event.evaluation.status, event.evaluation.status_reason) for event in car.events}
    # No server opened the run, so nothing verified the commit of the CI job.
    assert found.pop(BUILT_FROM_RUN_COMMIT_ID) == ("unknown", "not_supplied_by_the_server")
    # No scan file was given, so no platform image of it was scanned.
    assert found.pop(own(ALL_PLATFORMS_SCANNED_AT_BUILD)) == ("fail", None)
    assert set(found.values()) == {("pass", None)}


def test_advisory_waives_the_failed_check(run: Run) -> None:
    assert run("--advisory") == ExitCode.OK


def test_the_record_of_a_build_verifies_and_replays(run: Run, tmp_path: Path) -> None:
    run()
    unit = tmp_path / "out" / "units" / "root"
    assert (
        verify_record(
            load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    report = replay_record(
        unit,
        scratch_dir=tmp_path / "state",
        allow_scratch_in_working_tree=False,
        allow_different_evaluator=False,
        signing_keys_source=signing_keys_source(),
    )
    assert report.problems == () and report.differences == ()
    assert report.replayed == 3


@pytest.mark.parametrize("starters", [(SIGNED_FOR_RUN_ID,)], ids=["with the provenance check"])
def test_the_signed_provenance_check_is_not_decided_on_a_run_this_cli_opened(run: Run, tmp_path: Path) -> None:
    assert run() == ExitCode.INDETERMINATE
    car = load_record(tmp_path / "out" / "units" / "root").car
    (event,) = [event for event in car.events if event.assertion.id == own(SIGNED_FOR_RUN_ID)]
    assert (event.evaluation.status, event.evaluation.status_reason) == ("unknown", "not_supplied_by_the_server")


def _say_scanned(unit: Path, car: dict[str, Any]) -> None:
    """Edit every kept evaluation input to say a scan read the first platform image, and repair the digests that name
    it, as a forger would."""
    refs = {ref["digest"]: ref for ref in car["evidence_refs"]}
    for event in car["events"]:
        old = event["provenance"]["input_digest"]
        if old is None:
            continue
        ref = refs[old]
        document = json.loads((unit.parent.parent / ref["path"]).read_bytes())
        document["vulnerability_findings"][0].update(scan_read=True, findings=[])
        data = canonical_bytes(document)
        (unit.parent.parent / ref["path"]).write_bytes(data)
        ref["digest"], ref["size_bytes"] = digest_of_bytes(data), len(data)
        event["provenance"]["input_digest"] = ref["digest"]
        refs[ref["digest"]] = ref


def test_an_input_edited_to_say_a_platform_image_was_scanned_fails_verification(run: Run, tmp_path: Path) -> None:
    run()
    unit = tmp_path / "out" / "units" / "root"
    rewrite_record(unit, lambda car: _say_scanned(unit, car))
    problems = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert any(problem.message == OTHER_FINDINGS_PART for problem in problems), problems
