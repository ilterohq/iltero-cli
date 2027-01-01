"""A runtime check keeps the reading it was given, redacted, and says everything from the kept copy."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IAC_RUNTIME_CHECK_ACTIVITY
from iltero_schemas.models.common.redaction import is_redaction_marker
from iltero_schemas.models.common.scanners import PIPELINE
from iltero_schemas.models.common.sent_documents import SentDocumentLimits, within_json_shape
from iltero_schemas.models.iac.identity_resolution import read_identity_named
from iltero_schemas.models.iac.scanner_check_mapping import ScannerChecks, checks_to_run
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.models.iac.scanner_reports.prowler import read_prowler
from iltero_schemas.models.iac.scanner_reports.prowler_reading import prowler_reading
from iltero_schemas.models.iac.scanner_verdicts import deployed_resource_verdicts
from iltero_schemas.models.iac.sent_document_limits import StageSentLimits
from iltero_schemas.models.iac.unresolved_resources import EMPTY_READING_DIGEST
from iltero_schemas.scanner_check_mappings.iac.shipped import SHIPPED_MAPPING

from iltero.assurance.iac.run.kept_scans import Redaction
from iltero.assurance.iac.run.scanner_check_mappings import project_scanner_check_mapping
from iltero.assurance.iac.runtime.check import reading as reading_module
from iltero.assurance.iac.runtime.check.reading import KeptReading, check_reading, keep_reading, write_reading
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.stage import StageFiles
from iltero.config.schema import RedactionConfig
from iltero.core.exceptions import EvaluatorError, InvalidInputError, UsageError
from tests.unit.assurance.iac.runtime.check.local_samples import (
    ACCOUNT,
    EMPTY,
    FULL,
    NAMING_NO_SELECTED_CATEGORY,
    NO_SECRETS,
    OBSERVED_AT,
    RAW_REPORT,
    sample,
)

OBSERVED_EPOCH = int(datetime(2026, 12, 4, 21, 10, tzinfo=UTC).timestamp())
EMPTY_SAMPLE = EMPTY
# Each sample with the report the pipeline gave for it: a report of its own, or the one the sample kept.
FULL_SAMPLES = (FULL, NAMING_NO_SELECTED_CATEGORY)
_sample = sample


def _files(tmp_path: Path, observed_at: str = OBSERVED_AT) -> StageFiles:
    return StageFiles(OutLayout(tmp_path / "out", "database"), Stage.RUNTIME, observed_at)


def _given(tmp_path: Path, report: object) -> Path:
    path = tmp_path / "report.ocsf.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def _keep(tmp_path: Path, report: object, *, redaction: Redaction = NO_SECRETS, observed_at: str = OBSERVED_AT) -> Any:
    return keep_reading(
        _files(tmp_path, observed_at),
        tool="prowler",
        report=_given(tmp_path, report),
        project_mapping=None,
        redaction=redaction,
    )


def _nothing_written(tmp_path: Path) -> bool:
    return not (tmp_path / "out").exists()


def _with(**changes: Any) -> list[dict[str, Any]]:
    """The contract's report with ``changes`` made to its first finding."""
    report = copy.deepcopy(RAW_REPORT)
    report[0].update(changes)
    return report


def _report_at(seconds_after_the_check: int) -> list[dict[str, Any]]:
    report = copy.deepcopy(RAW_REPORT)
    for finding in report:
        finding["time"] = OBSERVED_EPOCH + seconds_after_the_check
    return report


def _written(tmp_path: Path) -> dict[str, bytes]:
    return {
        p.relative_to(tmp_path / "out").as_posix(): p.read_bytes() for p in (tmp_path / "out").rglob("*") if p.is_file()
    }


# --- The contract's samples -------------------------------------------------------------------------------------------


def _check_against_sample(tmp_path: Path, kept: KeptReading, name: str) -> None:
    record, texts = _sample(name)
    written = _written(tmp_path)
    register = {ref["path"]: ref for ref in record["evidence_refs"]}
    wanted = [kept.report, *(each.copy for each in kept.mappings)]
    if kept.scan is not None:
        wanted.append(kept.scan.observations_entry)
    for entry in wanted:
        assert written[entry.path] == texts[entry.path].encode(), entry.path
        assert entry.as_dict() == register[entry.path], entry.path
    assert kept.report.digest == kept.report_digest == record["stages"]["runtime"]["redaction"]["input"]["digest"]
    assert kept.redaction == record["stages"]["runtime"]["redaction"]
    assert kept.read_at == record["change"]["read_at"]
    assert [each.model_dump(mode="json") for each in kept.reading_covers] == record["change"]["reading_covers"]


@pytest.mark.parametrize("name", FULL_SAMPLES)
@pytest.mark.usefixtures("written_as_the_samples")
def test_the_kept_report_observations_and_mapping_copy_are_byte_for_byte_the_contract_s(
    tmp_path: Path, name: str
) -> None:
    record, texts = _sample(name)
    report = RAW_REPORT if name == FULL_SAMPLES[0] else json.loads(texts[_report_path(record)])
    kept = _keep(tmp_path, report)
    _check_against_sample(tmp_path, kept, name)
    stage_report = record["stages"]["runtime"]["scanners"]["reports"][0]
    assert kept.tool_version == stage_report["tool_version"]
    assert kept.scan is not None and kept.scan.observations.report_digest == stage_report["report_digest"]
    assert kept.scan.observations_path == stage_report["observations"]
    assert kept.scan.redacted_values == stage_report["redacted_values"]
    assert not kept.is_empty


def _report_path(record: dict[str, Any]) -> str:
    return str(
        next(ref["path"] for ref in record["evidence_refs"] if ref["path"].rsplit("/", 1)[-1].startswith("sha256-"))
    )


@pytest.mark.usefixtures("written_as_the_samples")
def test_the_empty_reading_is_byte_for_byte_the_contract_s_and_names_no_source(tmp_path: Path) -> None:
    kept = keep_reading(_files(tmp_path), tool="prowler", report=None, project_mapping=None, redaction=NO_SECRETS)
    _check_against_sample(tmp_path, kept, EMPTY_SAMPLE)
    assert kept.is_empty and kept.report_digest == EMPTY_READING_DIGEST and kept.report.source is None
    assert kept.kept_report == [] and (tmp_path / "out" / kept.report.path).read_bytes() == canonical_bytes([])
    assert kept.scan is None
    assert (kept.read_at, kept.reading_covers, kept.resource_names, kept.tool_version) == (None, (), (), None)


def test_a_report_the_pipeline_gave_names_its_file_and_no_digest_in_a_local_run(tmp_path: Path) -> None:
    kept = _keep(tmp_path, RAW_REPORT)
    assert kept.report.source == {"name": "report.ocsf.json", "digest": None}


def test_the_stage_keeps_its_files_in_its_own_folder(tmp_path: Path) -> None:
    kept = _keep(tmp_path, RAW_REPORT)
    paths = {kept.report.path, kept.scan.observations_path, *(each.copy.path for each in kept.mappings)}
    assert {path.rsplit("/", 1)[0] for path in paths if path} == {"units/database/runtime"}
    assert set(_written(tmp_path)) == paths
    # A kept file's name is the same on every platform: forward slashes, never the operating system's separator.
    assert not any("\\" in path for path in paths if path)


# --- Everything comes from the kept, redacted copy ---------------------------------------------------------------


def test_nothing_of_the_raw_report_is_kept_or_reported_beyond_what_the_contract_keeps(tmp_path: Path) -> None:
    kept = _keep(tmp_path, _with(message="RAW-ONLY-WORDS", unmapped={"note": "RAW-ONLY-WORDS"}))
    assert not any(b"RAW-ONLY-WORDS" in data for data in _written(tmp_path).values())
    assert "RAW-ONLY-WORDS" not in repr(kept)


def test_observations_and_the_reading_are_the_ones_the_kept_copy_gives(tmp_path: Path) -> None:
    kept = _keep(tmp_path, RAW_REPORT)
    on_disk = json.loads((tmp_path / "out" / kept.report.path).read_bytes())
    mapped = checks_to_run([SHIPPED_MAPPING], "prowler", Stage.RUNTIME)
    source = Source(kept.report_digest, None, None, None, PIPELINE, None)
    assert read_prowler(on_disk, mapped, source) == kept.scan.observations
    assert kept.kept_report == on_disk
    reading = prowler_reading(on_disk, mapped)
    assert (kept.read_at, kept.reading_covers, kept.resource_names) == (
        reading.read_at,
        (reading.covers,),
        tuple(reading.resource_identifiers),
    )
    written = json.loads((tmp_path / "out" / str(kept.scan.observations_path)).read_bytes())
    assert written == kept.scan.observations.model_dump(mode="json", by_alias=True)


def test_a_hidden_account_reaches_no_file_and_no_value_of_the_result(tmp_path: Path) -> None:
    hiding = Redaction(policy_from_config(None), (ACCOUNT,), TOOL_RUN_DIGESTS)
    kept = _keep(tmp_path, RAW_REPORT, redaction=hiding)
    assert ACCOUNT in json.dumps(RAW_REPORT)
    assert not any(ACCOUNT.encode() in data for data in _written(tmp_path).values())
    assert (
        ACCOUNT not in repr(kept) and ACCOUNT not in json.dumps(kept.kept_report) and ACCOUNT not in str(kept.redaction)
    )
    assert kept.reading_covers == () and kept.resource_names == ()
    assert kept.scan.redacted_values and sum(kept.scan.redacted_values.values()) > 0
    assert ACCOUNT not in kept.scan.observations.model_dump_json()


def test_an_account_field_and_resource_names_the_project_policy_hides_reach_no_file_or_value(tmp_path: Path) -> None:
    policy = policy_from_config(
        RedactionConfig(additional_paths=["cloud.account.uid", "resources[*].uid"], exempt_paths=[])
    )
    report = copy.deepcopy(RAW_REPORT)
    account_level = copy.deepcopy(report[0])
    account_level["resources"][0]["uid"] = ":".join(("arn", "aws", "iam", "", ACCOUNT, "root"))
    report.append(account_level)
    kept = _keep(tmp_path, report, redaction=Redaction(policy, (), TOOL_RUN_DIGESTS))
    findings: list[dict[str, Any]] = kept.kept_report
    assert all(is_redaction_marker(finding["cloud"]["account"]["uid"]) for finding in findings)
    assert all(is_redaction_marker(finding["resources"][0]["uid"]) for finding in findings)
    assert kept.reading_covers == () and kept.resource_names == ()
    assert not any(ACCOUNT.encode() in data for data in _written(tmp_path).values())
    for shown in (
        repr(kept),
        json.dumps(kept.kept_report),
        str(kept.redaction),
        kept.scan.observations.model_dump_json(),
    ):
        assert ACCOUNT not in shown


def test_a_project_mapping_adds_its_checks_to_the_ones_the_report_is_read_against(tmp_path: Path) -> None:
    shipped = _prowler_check(SHIPPED_MAPPING)
    project = tmp_path / "project"
    project.mkdir()
    mapping = project / "mapping.json"
    own = {**shipped, "rule_ids": ["a_check_the_project_maps"]}
    mapping.write_text(
        json.dumps(
            {
                "apiVersion": "iltero.com/v1",
                "kind": "ScannerCheckMapping",
                "metadata": {"id": "ACME.SCANNER_CHECKS.RUNTIME", "version": "1.0.0"},
                "spec": {
                    "assertion_mappings": [
                        {
                            "assertion": {
                                "id": "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED",
                                "version": "1.0.0",
                                "digest": "sha256:" + "a" * 64,
                            },
                            "scanner_checks": [own],
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    projected = project_scanner_check_mapping(mapping, project)
    report = copy.deepcopy(RAW_REPORT)
    report[0]["metadata"]["event_code"] = "a_check_the_project_maps"
    out = tmp_path / "with"
    out.mkdir()
    kept = keep_reading(
        _files(out), tool="prowler", report=_given(out, report), project_mapping=projected, redaction=NO_SECRETS
    )
    assert [each.origin for each in kept.mappings] == ["file", "shipped"]
    assert {result.rule_id for result in kept.scan.observations.results} >= {"a_check_the_project_maps"}
    # Without the project's mapping, the same finding is a check nothing maps.
    bare = tmp_path / "bare"
    bare.mkdir()
    without = _keep(bare, report)
    assert "a_check_the_project_maps" not in {result.rule_id for result in without.scan.observations.results}
    assert without.scan.observations.results_of_unmapped_checks == kept.scan.observations.results_of_unmapped_checks + 1


def _prowler_check(mapping: Any) -> dict[str, Any]:
    for entry in mapping.spec.assertion_mappings:
        for checks in entry.scanner_checks:
            if checks.tool == "prowler" and checks.stage is Stage.RUNTIME:
                return dict(checks.model_dump(mode="json", by_alias=True))
    raise AssertionError("the shipped mapping has no runtime check of prowler")


def test_a_report_with_a_lone_surrogate_in_a_kept_string_is_an_input_error_and_leaves_nothing(tmp_path: Path) -> None:
    path = tmp_path / "report.ocsf.json"
    path.write_text(json.dumps(_with(status_code="\ud800")), encoding="utf-8")
    with pytest.raises(InvalidInputError):
        keep_reading(_files(tmp_path), tool="prowler", report=path, project_mapping=None, redaction=NO_SECRETS)
    assert _nothing_written(tmp_path)


def test_a_scanner_version_the_mapping_does_not_allow_is_kept_and_decides_nothing(tmp_path: Path) -> None:
    report = copy.deepcopy(RAW_REPORT)
    for finding in report:
        finding["metadata"]["product"]["version"] = "5.54.0"
    kept = _keep(tmp_path, report)
    assert kept.tool_version == "5.54.0"
    checks = ScannerChecks.model_validate(_prowler_check(SHIPPED_MAPPING))
    identity = read_identity_named("aws", kept.resource_names[0])
    verdicts = deployed_resource_verdicts(checks, kept.scan.observations, [identity])
    assert {verdict.status_reason for verdict in verdicts.values()} == {"scanner_version_not_allowed"}
    assert {verdict.status for verdict in verdicts.values()} == {"not_evaluated"}


# --- Refusals leave nothing behind ------------------------------------------------------------------------------------


def test_a_file_that_is_not_json_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "report.ocsf.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(InvalidInputError, match="cannot be read"):
        keep_reading(_files(tmp_path), tool="prowler", report=path, project_mapping=None, redaction=NO_SECRETS)
    assert _nothing_written(tmp_path)


def test_an_empty_list_is_refused_and_points_to_the_empty_reading(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="empty reading"):
        _keep(tmp_path, [])
    assert _nothing_written(tmp_path)


def test_a_report_over_the_largest_the_reader_takes_is_refused_and_one_at_it_is_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    size = len(_given(tmp_path, RAW_REPORT).read_bytes())
    prowler = "iltero.assurance.iac.adapters.scanners.prowler.MAX_GIVEN_BYTES"
    monkeypatch.setattr(prowler, size - 1)
    with pytest.raises(InvalidInputError):
        _keep(tmp_path, RAW_REPORT)
    assert _nothing_written(tmp_path)
    monkeypatch.setattr(prowler, size)
    _keep(tmp_path, RAW_REPORT)


@pytest.mark.parametrize("what", ["status", "status_id"])
def test_a_finding_a_mute_list_silenced_is_refused(tmp_path: Path, what: str) -> None:
    with pytest.raises(InvalidInputError, match="mute list"):
        _keep(tmp_path, _with(**{what: "Suppressed" if what == "status" else 3}))
    assert _nothing_written(tmp_path)


def test_findings_of_two_scanner_versions_are_refused(tmp_path: Path) -> None:
    report = copy.deepcopy(RAW_REPORT)
    report[0]["metadata"]["product"]["version"] = "5.54.0"
    with pytest.raises(InvalidInputError, match="more than one version"):
        _keep(tmp_path, report)
    assert _nothing_written(tmp_path)


def test_findings_of_two_times_are_refused(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="more than one time"):
        _keep(tmp_path, _with(time=RAW_REPORT[0]["time"] + 1))
    assert _nothing_written(tmp_path)


def test_a_report_dated_300_seconds_after_the_check_is_kept_and_one_a_second_later_is_refused(tmp_path: Path) -> None:
    kept = _keep(tmp_path, _report_at(300))
    assert kept.read_at == "2026-12-04T21:15:00Z"
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(InvalidInputError, match="300 seconds after the check"):
        _keep(other, _report_at(301))
    assert _nothing_written(other)


def test_a_report_dated_long_before_the_check_is_kept(tmp_path: Path) -> None:
    assert _keep(tmp_path, _report_at(-86400)).read_at == "2026-12-03T21:10:00Z"


def _limits(report_bytes: int, report_values: int, observation_bytes: int, observation_values: int) -> Any:
    def limits(activity: str, stage: Stage) -> StageSentLimits:
        assert activity == IAC_RUNTIME_CHECK_ACTIVITY and stage is Stage.RUNTIME
        return StageSentLimits(
            documents={
                "scanner_report": SentDocumentLimits(max_bytes=report_bytes, max_values=report_values),
                "scanner_observations": SentDocumentLimits(max_bytes=observation_bytes, max_values=observation_values),
            },
            max_stage_bytes=1 << 30,
        )

    return limits


def _values_in(data: bytes) -> int:
    return next(count for count in range(1, 10_000_000) if within_json_shape(data, count))


@pytest.mark.parametrize("which", ["report_bytes", "report_values", "observation_bytes", "observation_values"])
def test_each_limit_of_a_kept_file_accepts_the_file_at_it_and_refuses_one_over_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    probe = tmp_path / "probe"
    probe.mkdir()
    kept = _keep(probe, RAW_REPORT)
    report = (probe / "out" / kept.report.path).read_bytes()
    observations = (probe / "out" / str(kept.scan.observations_path)).read_bytes()
    exact = {
        "report_bytes": len(report),
        "report_values": _values_in(report),
        "observation_bytes": len(observations),
        "observation_values": _values_in(observations),
    }
    roomy = {
        "report_bytes": 1 << 30,
        "report_values": 1 << 30,
        "observation_bytes": 1 << 30,
        "observation_values": 1 << 30,
    }

    def limits(change: int) -> Any:
        return _limits(**(roomy | {which: exact[which] + change}))

    over, at = tmp_path / "over", tmp_path / "at"
    over.mkdir()
    at.mkdir()
    monkeypatch.setattr(reading_module, "sent_document_limits", limits(-1))
    with pytest.raises(InvalidInputError, match="limit|values"):
        _keep(over, RAW_REPORT)
    assert _nothing_written(over)
    monkeypatch.setattr(reading_module, "sent_document_limits", limits(0))
    assert _keep(at, RAW_REPORT).report_digest == kept.report_digest


def test_a_scanner_with_no_adapter_and_one_that_reads_the_plan_are_usage_errors(tmp_path: Path) -> None:
    for tool in ("grype", "checkov"):
        with pytest.raises(UsageError, match="--scanner"):
            keep_reading(_files(tmp_path), tool=tool, report=None, project_mapping=None, redaction=NO_SECRETS)
    assert _nothing_written(tmp_path)


def test_a_stage_other_than_runtime_is_refused(tmp_path: Path) -> None:
    files = StageFiles(OutLayout(tmp_path / "out", "database"), Stage.PLAN, OBSERVED_AT)
    with pytest.raises(EvaluatorError, match="runtime stage"):
        keep_reading(files, tool="prowler", report=None, project_mapping=None, redaction=NO_SECRETS)
    assert _nothing_written(tmp_path)


def test_mappings_that_name_no_check_of_the_scanner_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def none(*_: object) -> list[str]:
        raise ValueError("no scanner checks entry")

    monkeypatch.setattr(reading_module, "checks_to_run", none)
    with pytest.raises(InvalidInputError, match="No scanner check mapping"):
        keep_reading(_files(tmp_path), tool="prowler", report=None, project_mapping=None, redaction=NO_SECRETS)
    assert _nothing_written(tmp_path)


@pytest.mark.parametrize("given", [True, False], ids=["a report", "the empty reading"])
def test_checking_a_reading_writes_no_file(tmp_path: Path, given: bool) -> None:
    report = _given(tmp_path, RAW_REPORT) if given else None
    check_reading(
        _files(tmp_path), tool="prowler", report=report, project_mapping=None, redaction=NO_SECRETS, served_mapping=None
    )
    assert _nothing_written(tmp_path)


def test_writing_a_checked_reading_no_longer_reads_the_report_file(tmp_path: Path) -> None:
    path = _given(tmp_path, RAW_REPORT)
    checked = check_reading(
        _files(tmp_path), tool="prowler", report=path, project_mapping=None, redaction=NO_SECRETS, served_mapping=None
    )
    path.unlink()
    kept = write_reading(_files(tmp_path), checked)
    assert (tmp_path / "out" / kept.report.path).is_file()
    assert kept.kept_report == checked.kept_report


def test_a_checked_reading_is_not_written_at_another_stage(tmp_path: Path) -> None:
    checked = check_reading(
        _files(tmp_path), tool="prowler", report=None, project_mapping=None, redaction=NO_SECRETS, served_mapping=None
    )
    plan = StageFiles(OutLayout(tmp_path / "out", "database"), Stage.PLAN, OBSERVED_AT)
    with pytest.raises(EvaluatorError, match="runtime stage"):
        write_reading(plan, checked)
    assert _nothing_written(tmp_path)
