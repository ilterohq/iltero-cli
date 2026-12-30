"""The lines a report adds beside a failed vulnerability check of an image deployment: each finding the check fails on,
and the exception that covers it or came close."""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.fields import AssertionRef
from iltero_schemas.models.common.git import GitRepository
from iltero_schemas.models.common.served_exceptions import ServedException
from iltero_schemas.models.image.images_an_exception_covers import BuildsOfASourceRepository
from iltero_schemas.models.image.vulnerability_exceptions import finding_key
from iltero_schemas.models.image.vulnerability_findings import VulnerabilityFinding
from iltero_schemas.models.image.vulnerability_findings_input import PlatformImageFindings
from iltero_schemas.models.image.vulnerability_markers import NoBuildAccepted, PlatformImageNotCheckable

from iltero.assurance.car.report.activities.registry import activity_report
from iltero.assurance.car.report.display import NoteLine
from iltero.assurance.image.deploy import vulnerability_notes
from iltero.assurance.image.deploy.vulnerability_notes import finding_lines, finding_lines_of
from iltero.core.exceptions import EvaluatorError
from tests.unit.assurance.car.cited_scan_deploy import PLATFORM, PLATFORM_NAME
from tests.unit.assurance.image.deploy.failed_findings import (
    ASSERTION_DIGEST,
    FINDING_IDS,
    INSTALLED_VERSION,
    NO_CRITICAL_OR_HIGH_AT_DEPLOY,
    NO_FIXABLE_CRITICAL_OR_HIGH,
    PACKAGE_URL,
    REFERENCE_TIME,
    REPOSITORY,
    exception,
    failed_deploy,
)

NOT_SCANNED = "platform_image_not_scanned"
# The images the sample's accepted build is covered by: the builds of its source repository.
_BUILDS = BuildsOfASourceRepository(kind="builds", source_repository=GitRepository.model_validate(REPOSITORY))


def _line(vulnerability_id: str, platform: str = PLATFORM_NAME) -> str:
    return (
        f"Vulnerability {vulnerability_id} in glibc-2.44 {INSTALLED_VERSION} ({platform}): "
        "not met, no exception covers it."
    )


def _excepted(vulnerability_id: str, exception_id: str, until: str = "2027-02-01T00:00:00Z") -> str:
    return (
        f"Vulnerability {vulnerability_id} in glibc-2.44 {INSTALLED_VERSION} ({PLATFORM_NAME}): "
        f"not met, excepted by {exception_id} until {until}."
    )


def _texts(tmp_path: Path, **kwargs: Any) -> list[str]:
    record, files = failed_deploy(tmp_path, **kwargs)
    return [line.text() for line in finding_lines_of(record, files).get(NO_CRITICAL_OR_HIGH_AT_DEPLOY, ())]


def test_every_finding_no_exception_covers_has_a_line(tmp_path: Path) -> None:
    assert _texts(tmp_path) == [_line(each) for each in FINDING_IDS]


def test_the_findings_no_exception_covers_come_first_then_those_one_covers(tmp_path: Path) -> None:
    covering = [exception("exc_1", FINDING_IDS[1]), exception("exc_2", FINDING_IDS[3])]
    assert _texts(tmp_path, exceptions=covering) == [
        _line(FINDING_IDS[0]),
        _line(FINDING_IDS[2]),
        _excepted(FINDING_IDS[1], "exc_1"),
        _excepted(FINDING_IDS[3], "exc_2"),
    ]


def test_a_finding_the_check_does_not_fail_on_has_no_line() -> None:
    low = _finding(FINDING_IDS[1]).model_copy(update={"severity": "low"})
    part = [
        PlatformImageFindings(
            platform_digest=PLATFORM, platform=None, scan_read=True, findings=[_finding(FINDING_IDS[0]), low]
        )
    ]
    assert _all(part, []) == [_line(FINDING_IDS[0])]


def test_the_check_of_findings_with_a_fix_available_lists_only_those_with_a_fix() -> None:
    with_fix = _finding(FINDING_IDS[0]).model_copy(update={"fix_state": "fix_available"})
    part = [
        PlatformImageFindings(
            platform_digest=PLATFORM, platform=None, scan_read=True, findings=[with_fix, _finding(FINDING_IDS[1])]
        )
    ]
    fixable = AssertionRef(id=NO_FIXABLE_CRITICAL_OR_HIGH, version="1.0.0", digest=ASSERTION_DIGEST)
    lines = finding_lines(
        fixable,
        part,
        [],
        {},
        {PLATFORM: PLATFORM_NAME},
        images=_BUILDS,
        environment="production",
        at=REFERENCE_TIME,
    )
    assert [line.values["vulnerability_id"] for line in lines] == [FINDING_IDS[0]]


def test_a_check_that_did_not_fail_has_no_lines(tmp_path: Path) -> None:
    record, files = failed_deploy(tmp_path)
    passed = [
        event.model_copy(update={"evaluation": event.evaluation.model_copy(update={"status": "pass"})})
        for event in record.car.events
    ]
    unchanged = dataclasses.replace(record, car=record.car.model_copy(update={"events": passed}))
    assert finding_lines_of(unchanged, files) == {}


NEAR_MISSES = [
    (
        "expired",
        {
            "valid_from": "2026-01-01T00:00:00Z",
            "expires_at": "2026-06-01T00:00:00Z",
            "approved_at": "2026-01-01T00:00:00Z",
        },
        "Not met. Exception exc_9 expired on 2026-06-01T00:00:00Z.",
    ),
    (
        "not_yet_in_force",
        {"valid_from": "2027-01-01T00:00:00Z", "expires_at": "2027-06-01T00:00:00Z"},
        "Not met. Exception exc_9 is not yet in force: it starts on 2027-01-01T00:00:00Z.",
    ),
    (
        "for_another_environment",
        {"environment": "staging"},
        "Not met. Exception exc_9 is for the environment staging, not production.",
    ),
    (
        "for_builds_of_another_source_repository",
        {"images": {"kind": "builds", "source_repository": {**REPOSITORY, "repository_id": "9999"}}},
        "Not met. Exception exc_9 is for the builds of a source repository the deployed image was not built from.",
    ),
    (
        "for_external_images_of_another_image_repository",
        {"images": {"kind": "external_images", "image_repository": "docker.io/library/nginx"}},
        "Not met. Exception exc_9 is for the external images accepted from docker.io/library/nginx, and the deployed "
        "image is not one of them.",
    ),
    (
        "approved_for_another_document_of_the_assertion",
        {"assertion_digest": "sha256:" + "1" * 64},
        "Not met. Exception exc_9 was approved for another version of this assertion.",
    ),
    (
        "approved_after_the_reference_time",
        {"approved_at": "2026-12-30T00:00:00Z", "expires_at": "2027-02-01T00:00:00Z"},
        "Not met. Exception exc_9 was approved at 2026-12-30T00:00:00Z, after the stage's reference time "
        f"{REFERENCE_TIME}.",
    ),
]


@pytest.mark.parametrize(("reason", "changes", "sentence"), NEAR_MISSES, ids=[each[0] for each in NEAR_MISSES])
def test_a_finding_an_exception_came_close_to_covering_is_followed_by_the_note_of_that_exception(
    tmp_path: Path, reason: str, changes: dict[str, Any], sentence: str
) -> None:
    lines = _texts(tmp_path, exceptions=[exception("exc_9", FINDING_IDS[0], **changes)])
    assert lines[:2] == [_line(FINDING_IDS[0]), sentence]
    assert lines[2:] == [_line(each) for each in FINDING_IDS[1:]]


def test_every_reason_the_contract_words_for_a_near_miss_is_tested() -> None:
    assert {each[0] for each in NEAR_MISSES} | {"run_names_no_environment"} == set(
        DISPLAY_WORDS.notes.no_exception_in_force
    )


def test_a_finding_no_exception_is_about_has_no_note_after_its_line(tmp_path: Path) -> None:
    other = exception("exc_9", "CVE-2099-1")
    assert _texts(tmp_path, exceptions=[other]) == [_line(each) for each in FINDING_IDS]


def _finding(vulnerability_id: str) -> VulnerabilityFinding:
    return VulnerabilityFinding(
        vulnerability_id=vulnerability_id,
        package_url=PACKAGE_URL,
        package_name="glibc-2.44",
        installed_version=INSTALLED_VERSION,
        location=None,
        severity="high",
        fix_state="fix_state_unknown",
        vendor_says_not_affected=False,
    )


def _part(*ids: str) -> list[PlatformImageFindings]:
    return [
        PlatformImageFindings(
            platform_digest=PLATFORM, platform=None, scan_read=True, findings=[_finding(each) for each in ids]
        )
    ]


def _assertion() -> AssertionRef:
    return AssertionRef(id=NO_CRITICAL_OR_HIGH_AT_DEPLOY, version="1.0.0", digest=ASSERTION_DIGEST)


def _all(
    part: Any,
    exceptions: list[dict[str, Any]],
    related: Any = None,
    platforms: Any = None,
    environment: str | None = "production",
) -> list[str]:
    return [
        line.text()
        for line in finding_lines(
            _assertion(),
            part,
            [ServedException.model_validate(each) for each in exceptions],
            related or {},
            {PLATFORM: PLATFORM_NAME} if platforms is None else platforms,
            images=_BUILDS,
            environment=environment,
            at=REFERENCE_TIME,
        )
    ]


def test_a_run_that_names_no_environment_says_so_beside_the_exception() -> None:
    lines = _all(_part(FINDING_IDS[0]), [exception("exc_9", FINDING_IDS[0])], environment=None)
    assert lines[1] == "Not met. Exception exc_9 is for the environment production, and the run names no environment."


def test_a_finding_named_by_its_cve_alias_is_excepted(tmp_path: Path) -> None:
    finding = _finding("GHSA-aaaa-bbbb-cccc")
    related = {(PLATFORM, finding_key(finding)): frozenset({"CVE-2026-5"})}
    lines = _all(_part("GHSA-aaaa-bbbb-cccc"), [exception("exc_1", "CVE-2026-5")], related)
    assert lines == [
        "Vulnerability GHSA-aaaa-bbbb-cccc in glibc-2.44 2.44-r26 (linux/amd64): not met, excepted by exc_1 until "
        "2027-02-01T00:00:00Z."
    ]


def test_a_platform_the_index_does_not_name_reads_platform_not_named() -> None:
    (line,) = _all(_part(FINDING_IDS[0]), [], platforms={PLATFORM: None})
    assert line == _line(FINDING_IDS[0], "platform not named")
    (line,) = _all(_part(FINDING_IDS[0]), [], platforms={})
    assert line == _line(FINDING_IDS[0], "platform not named")


def test_an_installed_version_that_is_empty_reads_version_not_stated() -> None:
    finding = _finding(FINDING_IDS[0]).model_copy(update={"installed_version": ""})
    part = [PlatformImageFindings(platform_digest=PLATFORM, platform=None, scan_read=True, findings=[finding])]
    (line,) = _all(part, [])
    assert "glibc-2.44 version not stated (linux/amd64)" in line


def test_findings_that_were_not_read_are_named_and_no_finding_line_is_made() -> None:
    marker = NoBuildAccepted.model_validate({"__unknown": True, "reason": "no_build_accepted"})
    assert _all(marker, []) == [DISPLAY_WORDS.notes.vulnerability_findings_not_all_listed.findings_not_read.text]


def test_a_platform_image_whose_findings_were_not_read_is_named_beside_the_lines_of_the_others() -> None:
    unread = PlatformImageFindings(
        platform_digest="sha256:" + "f" * 64,
        platform=None,
        scan_read=False,
        findings=[
            PlatformImageNotCheckable.model_validate({"__unknown": True, "reason": "platform_image_not_scanned"})
        ],
    )
    lines = _all([*_part(FINDING_IDS[0]), unread], [])
    assert lines == [
        _line(FINDING_IDS[0]),
        DISPLAY_WORDS.notes.vulnerability_findings_not_all_listed.findings_not_read.text,
    ]


def _naming(exception_id: str, ids: list[str]) -> dict[str, Any]:
    """An exception that names every finding of ``ids``, which are in order."""
    named = exception(exception_id, ids[0])
    named["scope"]["excepted_findings"] = [
        {"vulnerability_id": each, "package_url": PACKAGE_URL, "installed_version": INSTALLED_VERSION} for each in ids
    ]
    return named


def test_a_failure_too_large_to_name_as_excepted_is_named_after_the_lines() -> None:
    ids = [f"CVE-2026-{number:06d}" for number in range(2600)]
    long_name = "p" * 250
    findings = [_finding(each).model_copy(update={"package_name": long_name}) for each in ids]
    part = [PlatformImageFindings(platform_digest=PLATFORM, platform=None, scan_read=True, findings=findings)]
    exceptions = [_naming(f"exc_{n}", ids[n * 200 : (n + 1) * 200]) for n in range(13)]
    lines = _all(part, exceptions)
    assert lines[-1] == DISPLAY_WORDS.notes.vulnerability_findings_not_all_listed.too_many_to_list.text
    assert len(lines) == len(ids) + 1


def test_no_lines_for_a_check_an_exception_about_findings_cannot_name() -> None:
    other = AssertionRef(id="ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED", version="1.0.0", digest=ASSERTION_DIGEST)
    assert (
        finding_lines(
            other,
            _part(FINDING_IDS[0]),
            [],
            {},
            {},
            images=_BUILDS,
            environment=None,
            at=REFERENCE_TIME,
        )
        == ()
    )


def test_the_platform_the_build_names_is_shown_in_the_lines_of_the_report(tmp_path: Path) -> None:
    record, files = failed_deploy(tmp_path)
    by_assertion = activity_report(record.car).finding_lines(record, files)
    assert [line.values["platform"] for line in by_assertion[NO_CRITICAL_OR_HIGH_AT_DEPLOY]] == [PLATFORM_NAME] * 4


def test_a_build_that_names_no_platform_gives_platform_not_named(tmp_path: Path) -> None:
    record, files = failed_deploy(tmp_path)
    build = record.car.change.build  # type: ignore[union-attr]
    unnamed = build.model_copy(
        update={"platforms": [each.model_copy(update={"platform": None}) for each in build.platforms]}
    )
    changed = dataclasses.replace(
        record, car=record.car.model_copy(update={"change": record.car.change.model_copy(update={"build": unnamed})})
    )
    lines = finding_lines_of(changed, files)[NO_CRITICAL_OR_HIGH_AT_DEPLOY]
    assert {line.values["platform"] for line in lines} == {"platform not named"}


def test_a_stage_whose_served_exceptions_cannot_be_read_has_no_lines_rather_than_wrong_ones(tmp_path: Path) -> None:
    record, files = failed_deploy(tmp_path, exceptions=[exception("exc_1", FINDING_IDS[0])])
    missing = dataclasses.replace(files, served_exceptions={})
    assert finding_lines_of(record, missing) == {}


def test_a_local_deployment_has_no_lines(tmp_path: Path) -> None:
    record, files = failed_deploy(tmp_path)
    local = dataclasses.replace(
        record, car=record.car.model_copy(update={"run": record.car.run.model_copy(update={"opened_by": "local"})})
    )
    assert finding_lines_of(local, files) == {}


def test_a_value_of_a_finding_is_cut_and_never_holds_a_line_break(tmp_path: Path) -> None:
    long_name = "x" * 250
    finding = _finding(FINDING_IDS[0]).model_copy(update={"package_name": long_name})
    part = [PlatformImageFindings(platform_digest=PLATFORM, platform=None, scan_read=True, findings=[finding])]
    (line,) = _all(part, [])
    assert long_name not in line and "x" * 200 in line


def test_a_finding_the_contract_cannot_word_is_left_out_with_its_near_miss_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worded = vulnerability_notes.finding_not_excepted_line

    def refuse_the_first(values: Mapping[str, str]) -> NoteLine:
        if FINDING_IDS[0] in values.values():
            raise EvaluatorError("refused")
        return worded(values)

    monkeypatch.setattr(vulnerability_notes, "finding_not_excepted_line", refuse_the_first)
    near_miss = exception("exc_9", FINDING_IDS[0], **NEAR_MISSES[0][1])
    assert _texts(tmp_path, exceptions=[near_miss]) == [_line(each) for each in FINDING_IDS[1:]]
