"""A plan stage records where each group of scanners it requires came from, and the project file it read them from."""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.run.plan_scanners import RequirementSources, requirement_sources_of
from tests.conftest import PROJECT_FILE, PROJECT_FILE_SOURCES, STARTER_FILES, TERRAFORM_FIXTURES
from tests.signing_keys_helper import signing_keys_source
from tests.unit.config.test_sources import CONFIG, _config
from tests.unit.conftest import record_plan_stage

CHECKOV = frozenset({"checkov"})
NO_PROJECT_FILE = RequirementSources(served=False, command_line=frozenset(), declared_in=None)


def _recorded(out: Path) -> tuple[list[dict[str, object]], dict[str, str] | None]:
    record = load_record(out / "units" / "root")
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    scanners = record.car.stages[next(iter(record.car.stages))].scanners
    assert scanners is not None
    groups = [group.model_dump(mode="json") for group in scanners.scanner_requirements]
    declared_in = scanners.scanner_requirements_declared_in
    return groups, None if declared_in is None else declared_in.model_dump(mode="json")


def test_a_group_the_project_file_declares_is_recorded_with_that_source_and_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scanner_requirements=(CHECKOV,),
        requirement_sources=PROJECT_FILE_SOURCES,
    )
    assert _recorded(out) == ([{"any_of": ["checkov"], "source": "project_file"}], PROJECT_FILE)


def test_a_scanner_given_on_the_command_line_is_recorded_as_a_group_of_one_from_the_command_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sources = RequirementSources(served=False, command_line=CHECKOV, declared_in=None)
    out = record_plan_stage(
        tmp_path, monkeypatch, STARTER_FILES, scanner_requirements=(CHECKOV,), requirement_sources=sources
    )
    assert _recorded(out) == ([{"any_of": ["checkov"], "source": "command_line"}], None)


def test_command_line_and_project_file_groups_each_keep_their_own_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    both = (frozenset({"checkov"}), frozenset({"trivy"}))
    sources = RequirementSources(served=False, command_line=frozenset({"trivy"}), declared_in=PROJECT_FILE)
    out = record_plan_stage(
        tmp_path, monkeypatch, STARTER_FILES, scanner_requirements=both, requirement_sources=sources
    )
    groups, declared_in = _recorded(out)
    assert [(group["any_of"], group["source"]) for group in groups] == [
        (["checkov"], "project_file"),
        (["trivy"], "command_line"),
    ]
    assert declared_in == PROJECT_FILE


def test_a_stage_that_read_a_project_file_declaring_no_group_still_names_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = TERRAFORM_FIXTURES.parent / "scanners" / "checkov-terraform-plan.json"
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scans=(("checkov", report),),
        requirement_sources=PROJECT_FILE_SOURCES,
    )
    assert _recorded(out) == ([], PROJECT_FILE)


def test_a_stage_that_read_no_project_file_names_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = TERRAFORM_FIXTURES.parent / "scanners" / "checkov-terraform-plan.json"
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scans=(("checkov", report),),
        requirement_sources=NO_PROJECT_FILE,
    )
    assert _recorded(out) == ([], None)


def test_every_group_of_a_run_the_server_opened_is_from_the_server() -> None:
    served = RequirementSources(served=True, command_line=frozenset(), declared_in=None)
    assert served.source_of(frozenset({"checkov", "trivy"})) == "server"
    assert served.source_of(CHECKOV) == "server"


def test_a_group_is_from_the_command_line_only_when_the_option_named_it() -> None:
    sources = RequirementSources(served=False, command_line=CHECKOV, declared_in=PROJECT_FILE)
    assert sources.source_of(CHECKOV) == "command_line"
    assert sources.source_of(frozenset({"checkov", "trivy"})) == "project_file"
    assert sources.source_of(frozenset({"trivy"})) == "project_file"


def test_a_scanner_passed_that_a_project_group_of_one_names_has_the_project_file_as_its_source(
    tmp_path: Path,
) -> None:
    config = _config(
        tmp_path,
        CONFIG.replace("  iac_scanner_requirements: []\n", "  iac_scanner_requirements: [{any_of: [trivy]}]\n"),
    )
    sources = requirement_sources_of(False, ("trivy", "checkov"), config)
    assert sources.source_of(frozenset({"trivy"})) == "project_file"
    assert sources.source_of(frozenset({"checkov"})) == "command_line"
