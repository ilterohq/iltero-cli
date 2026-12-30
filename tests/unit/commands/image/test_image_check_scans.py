"""``iltero image check --stage plan`` reading the vulnerability scans a pipeline gives a local check.

The pipeline runs Trivy and Grype itself and gives their files. The CLI keeps the files, records what each scan shows
of each platform image, and puts the findings in the evaluation input. The files come from the contract's captured
scanner reports. A build run the server opens takes no scan option, which ``Build`` of the tracked tests shows.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.context import MAX_INPUT_BYTES

from iltero.assurance.car import record_package, written_record_check
from iltero.assurance.car.loaded_record import Problem, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.image import artifact_stage
from iltero.assurance.image.vulnerability_scans import scan_stage
from iltero.core.exceptions import EvaluatorError, InvalidInputError, sanitize_error_message
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES
from tests.image_layouts import MANIFEST_TYPE, Layout, two_platforms
from tests.image_scans import (
    GIVEN,
    GRYPE_AND_TRIVY,
    REPOSITORY,
    WOLFI,
    Scanned,
    every_byte_under,
    input_findings,
    require_image_scanners,
    scan,
    wolfi_index,
)
from tests.signing_keys_helper import signing_keys_source
from tests.unit.commands.image.test_image_check_tracked import REPOSITORY as TRACKED_REPOSITORY
from tests.unit.commands.image.test_image_check_tracked import Build


@pytest.fixture
def local(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Scanned:
    return Scanned(tmp_path, monkeypatch, capsys, linked=False)


def test_a_local_build_with_trivy_and_grype_scans_passes_record_verify(local: Scanned) -> None:
    code, output = local.check(*GRYPE_AND_TRIVY)
    assert code == ExitCode.COVERAGE_GAP, output
    record = load_record(local.unit())
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    scans = local.record().change.vulnerability_scans
    assert scans is not None and {each.tool for each in scans.scans} == {"grype", "trivy"}


@pytest.fixture
def wolfi(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Scanned:
    return Scanned(tmp_path, monkeypatch, capsys, linked=False, index=wolfi_index())


@pytest.fixture
def build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Build:
    return Build(tmp_path, monkeypatch, capsys)


def test_scanner_and_scanner_report_come_in_pairs(local: Scanned) -> None:
    code, output = local.check("--scanner", "grype")
    assert code == ExitCode.USAGE_ERROR and "Give --scanner and --scanner-report in pairs. You gave 1 and 0." in output
    assert not local.out.exists()


def test_a_scanner_that_is_not_an_image_scanner_is_a_usage_error(local: Scanned) -> None:
    code, output = local.check(*scan("checkov", "osrelease_only_grype.json"))
    assert (
        code == ExitCode.USAGE_ERROR
        and "--scanner checkov: `iltero image check` reads reports of grype and trivy." in output
    )


@pytest.mark.parametrize("days", ["0", "-1", "31"])
def test_age_limit_outside_one_to_thirty_days_is_a_usage_error(local: Scanned, days: str) -> None:
    code, output = local.check(
        *scan("grype", "osrelease_only_grype.json"), "--vulnerability-database-age-limit-days", days
    )
    assert code == ExitCode.USAGE_ERROR, output
    assert not local.out.exists()


def test_age_limit_without_a_scan_or_required_scanner_is_a_usage_error(local: Scanned) -> None:
    code, output = local.check("--vulnerability-database-age-limit-days", "7")
    assert code == ExitCode.USAGE_ERROR and "requires a vulnerability scan, and the command reads none" in " ".join(
        output.split()
    )
    require_image_scanners(local.project, "[{any_of: [grype]}]")
    code, output = local.check("--vulnerability-database-age-limit-days", "7")
    assert code == ExitCode.COVERAGE_GAP, output


def test_scan_options_are_refused_at_a_deployment_stage(local: Scanned) -> None:
    deployed = f"{REPOSITORY}@sha256:{'3' * 64}"
    for option in (
        ("--image-layout", str(local.tmp_path)),
        ("--scanner", "grype"),
        ("--scanner-report", str(GIVEN / "osrelease_only_grype.json")),
        ("--scanner-package-list", str(GIVEN / "osrelease_only_cyclonedx.json")),
        ("--vulnerability-database-metadata", str(GIVEN / "trivy_database_metadata.json")),
        ("--java-database-metadata", str(GIVEN / "trivy_java_database_metadata.json")),
        ("--vulnerability-database-age-limit-days", "7"),
    ):
        code, output = local.build("--image", deployed, *option, stage="pre_deploy")
        assert code == ExitCode.USAGE_ERROR and f"{option[0]}" in output.replace(
            "--scanner/--scanner-report", option[0]
        ), output
        assert "The pre-deploy stage does not accept" in output


def test_image_layout_with_image_index_is_a_usage_error(local: Scanned) -> None:
    layout, image, _ = two_platforms(local.tmp_path)
    code, output = local.build(
        "--image", f"{REPOSITORY}@{image}", "--image-layout", str(layout.folder), "--image-index", str(local.index)
    )
    assert code == ExitCode.USAGE_ERROR and "Give --image-layout or --image-index, not both" in output


def test_image_layout_gives_the_index_the_record_keeps(local: Scanned) -> None:
    layout, image, platforms = two_platforms(local.tmp_path)
    code, output = local.build("--image", f"{REPOSITORY}@{image}", "--image-layout", str(layout.folder))
    assert code == ExitCode.COVERAGE_GAP, output
    change = local.record().change
    assert change.platform_digests == platforms  # type: ignore[union-attr]
    kept = (local.unit() / "plan" / "image-index.json").read_bytes()
    assert digest(kept) == image
    assert (
        verify_record(
            load_record(local.unit()),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_build_and_scan_files_over_the_record_limit_together_are_a_usage_error(
    local: Scanned, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = (GIVEN / "osrelease_only_grype.json").stat().st_size
    index = local.index.stat().st_size
    # Each file is within the limit alone, and the two are over it together.
    limit = report + index - 1
    assert report <= limit and index <= limit
    monkeypatch.setattr(record_package, "MAX_GIVEN_BYTES", limit)
    code, output = local.check(*scan("grype", "osrelease_only_grype.json"))
    assert code == ExitCode.USAGE_ERROR and "more than a record can keep" in output
    assert not local.out.exists()
    monkeypatch.setattr(record_package, "MAX_GIVEN_BYTES", limit + 1)
    code, output = local.check(*scan("grype", "osrelease_only_grype.json"))
    assert code == ExitCode.COVERAGE_GAP, output


def test_the_scan_files_kept_over_the_record_limit_are_a_usage_error(
    local: Scanned, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(record_package, "MAX_GIVEN_BYTES", 1024)
    code, output = local.check(*scan("grype", "osrelease_only_grype.json"))
    assert code == ExitCode.USAGE_ERROR and "more than a record can keep" in output
    assert not (local.unit() / "car.json").exists()


def test_scan_files_are_kept_under_plan_scans_with_their_source(local: Scanned) -> None:
    code, output = local.check(*GRYPE_AND_TRIVY)
    assert code == ExitCode.COVERAGE_GAP, output
    refs = {ref.ref_id: ref for ref in local.record().evidence_refs if ref.ref_id.startswith("plan/scans/")}
    assert refs and all(
        (local.out / ref.path).is_file() and ref.path.startswith("units/root/plan/scans/") for ref in refs.values()
    )
    report = next(ref for ref in refs.values() if "grype-report-" in ref.ref_id)
    given = (GIVEN / "osrelease_only_grype.json").read_bytes()
    # A report is kept as the contract's canonical copy, so its register line names the file given, not its digest.
    assert (
        report.source is not None and report.source.name == "osrelease_only_grype.json" and report.source.digest is None
    )
    assert report.canonicalization is not None and report.redaction_policy is not None
    assert (local.out / report.path).read_bytes() != given
    # A platform image's manifest is kept as the registry holds it, so its register line names its own digest.
    manifest = [ref for ref in refs.values() if "manifest-" in ref.ref_id]
    assert all(
        ref.source is not None and ref.source.digest == ref.digest and ref.redaction_policy is None for ref in manifest
    )


def test_the_evaluation_input_holds_the_findings_of_the_scans(wolfi: Scanned) -> None:
    code, output = wolfi.check(*WOLFI)
    assert code == ExitCode.COVERAGE_GAP, output
    (platform,) = input_findings(wolfi)
    assert platform["scan_read"] is True and platform["findings"]
    scans = wolfi.record().change.vulnerability_scans  # type: ignore[union-attr]
    assert scans is not None and scans.vulnerability_database_age_limit_days == 30


def test_a_required_image_scanner_with_no_report_reads_not_scanned(local: Scanned) -> None:
    require_image_scanners(local.project, "[{any_of: [grype]}, {any_of: [trivy]}]")
    code, output = local.check()
    assert code == ExitCode.COVERAGE_GAP, output
    scans = local.record().change.vulnerability_scans  # type: ignore[union-attr]
    assert scans is not None
    assert [group.any_of for group in scans.scanner_requirements] == [["grype"], ["trivy"]]
    assert {tuple(each.reasons) for each in scans.scans} == {("platform_image_not_scanned",)}
    findings = input_findings(local)
    assert [entry["scan_read"] for entry in findings] == [False, False]
    assert all(entry["findings"][0]["reason"] == "platform_image_not_scanned" for entry in findings)


def test_every_platform_image_scanned_holds_when_each_is_scanned(wolfi: Scanned) -> None:
    require_image_scanners(wolfi.project, "[{any_of: [grype]}]")
    code, output = wolfi.check(*WOLFI)
    assert code == ExitCode.COVERAGE_GAP, output
    assert all(entry["scan_read"] for entry in input_findings(wolfi))
    scans = wolfi.record().change.vulnerability_scans  # type: ignore[union-attr]
    assert scans is not None and all(each.scan_read for each in scans.scans)


def test_no_scan_and_no_required_scanner_keeps_vulnerability_scans_null(local: Scanned) -> None:
    code, output = local.check()
    assert code == ExitCode.COVERAGE_GAP, output
    assert local.record().change.vulnerability_scans is None  # type: ignore[union-attr]
    assert [entry["scan_read"] for entry in input_findings(local)] == [False, False]
    assert not (local.unit() / "plan" / "scans").exists()


def test_a_record_that_record_verify_would_refuse_is_not_written(
    local: Scanned, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = scan_stage.keep_scan_files

    def changing(stage_files: Any, files: Any, policy: Any) -> Any:
        entries = original(stage_files, files, policy)
        report = next(entry for entry in entries if "-report-" in entry.ref_id)
        (local.out / report.path).write_bytes(b"{}")
        return entries

    monkeypatch.setattr(artifact_stage, "keep_scan_files", changing)
    code, output = local.check(*GRYPE_AND_TRIVY)
    assert code == ExitCode.EVALUATOR_ERROR and "so the CLI wrote no record" in " ".join(output.split())
    assert not (local.unit() / "car.json").exists()
    # The gate is not an assertion's verdict, so no flag waives it.
    code, output = local.check(*GRYPE_AND_TRIVY, "--advisory")
    assert code == ExitCode.EVALUATOR_ERROR, output


def test_an_unreadable_scan_file_leaves_out_without_a_record(local: Scanned) -> None:
    code, output = local.check(*scan("grype", "no-such-report.json"))
    assert code == ExitCode.INVALID_INPUT, output
    assert not (local.unit() / "car.json").exists()
    link = local.tmp_path / "link.json"
    os.symlink(GIVEN / "osrelease_only_grype.json", link)
    code, output = local.check("--scanner", "grype", "--scanner-report", str(link))
    assert code == ExitCode.INVALID_INPUT and "is a link" in output
    assert not (local.unit() / "car.json").exists()


def test_a_hidden_value_in_a_package_list_is_in_no_kept_file_and_not_on_the_console(wolfi: Scanned) -> None:
    config = wolfi.project / ".iltero" / "config.yml"
    config.write_text(
        config.read_text(encoding="utf-8").replace(
            "additional_paths: []", "additional_paths: [operating_system.version_id]"
        ),
        encoding="utf-8",
    )
    code, output = wolfi.check(*WOLFI)
    assert code == ExitCode.COVERAGE_GAP, output
    scans = wolfi.record().change.vulnerability_scans  # type: ignore[union-attr]
    assert scans is not None
    (grype,) = scans.scans
    assert grype.package_counts_evidence_ref is None and grype.refused_package_counts is not None
    # The package counts are the only kept file that holds the version as this field. The report names it as another.
    assert b'"version_id":"20230201"' not in every_byte_under(wolfi.out) and "20230201" not in output
    assert not list((wolfi.unit() / "plan" / "scans").glob("package-counts-*"))


def test_a_trivy_metadata_file_with_a_value_the_policy_hides_exits_5(local: Scanned) -> None:
    config = local.project / ".iltero" / "config.yml"
    config.write_text(
        config.read_text(encoding="utf-8").replace("additional_paths: []", "additional_paths: [built]"),
        encoding="utf-8",
    )
    code, output = local.check(*GRYPE_AND_TRIVY)
    assert code == ExitCode.INVALID_INPUT and "holds a value the redaction policy hides" in output
    assert not (local.unit() / "car.json").exists()


def test_an_index_with_a_key_the_policy_hides_exits_5_names_the_file_and_is_not_kept(local: Scanned) -> None:
    config = local.project / ".iltero" / "config.yml"
    config.write_text(
        config.read_text(encoding="utf-8").replace("additional_paths: []", "additional_paths: [schemaVersion]"),
        encoding="utf-8",
    )
    code, output = local.check(*GRYPE_AND_TRIVY)
    flat = " ".join(output.split())
    assert code == ExitCode.INVALID_INPUT and sanitize_error_message(str(local.index)) in flat
    assert "keeps this file as the pipeline gave it" in flat
    assert not (local.unit() / "plan" / "image-index.json").exists()


@pytest.mark.parametrize(
    "option",
    [
        (),
        ("--scanner-package-list", str(GIVEN / "osrelease_only_cyclonedx.json")),
        ("--vulnerability-database-metadata", str(GIVEN / "trivy_database_metadata.json")),
        ("--java-database-metadata", str(GIVEN / "trivy_java_database_metadata.json")),
    ],
    ids=["a report", "a package list", "database metadata", "java database metadata"],
)
def test_scan_options_are_refused_in_a_build_run_before_the_token(build: Build, option: tuple[str, ...]) -> None:
    # A package list or database metadata is read with the report it goes with, so the options come as a set.
    code, output = build.check(
        *scan("grype", "osrelease_only_grype.json"), *scan("trivy", "osrelease_only_trivy.json"), *option
    )
    assert code == ExitCode.USAGE_ERROR, output
    said = " ".join(output.split())
    assert "A run the server opened does not accept" in said
    assert "--scanner-report" in said and (not option or option[0] in said)
    assert "A run the server opened reads no scan the pipeline gives." in said
    assert build.server.requests == []


def test_a_build_run_that_requires_no_scanner_reads_only_the_index_of_an_image_layout(build: Build) -> None:
    layout, image, _ = two_platforms(build.tmp_path)
    build.image = image
    code, output = build.check("--image-layout", str(layout.folder), build=("--image", f"{TRACKED_REPOSITORY}@{image}"))
    assert code == ExitCode.COVERAGE_GAP, output
    assert build.record().change.vulnerability_scans is None  # type: ignore[union-attr]


def test_age_limit_is_refused_in_a_build_run(build: Build) -> None:
    code, output = build.check(
        *scan("grype", "osrelease_only_grype.json"), "--vulnerability-database-age-limit-days", "7"
    )
    assert code == ExitCode.USAGE_ERROR and "--vulnerability-database-age-limit-days" in output
    assert "A run the server opened does not accept" in output
    assert build.server.requests == []


def test_a_tracked_build_ignores_the_configured_image_scanner_requirements(build: Build) -> None:
    require_image_scanners(build.project, "[{any_of: [grype]}]")
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    assert build.record().change.vulnerability_scans is None  # type: ignore[union-attr]


def test_a_missing_scan_file_in_a_build_run_is_refused_before_it_is_read(build: Build) -> None:
    code, output = build.check("--scanner", "grype", "--scanner-report", str(build.tmp_path / "no-such-report.json"))
    assert code == ExitCode.USAGE_ERROR and "A run the server opened does not accept" in output
    assert build.server.requests == []


def test_the_age_limit_alone_in_a_build_run_is_refused_as_an_option_of_a_run_the_server_opened(build: Build) -> None:
    code, output = build.check("--vulnerability-database-age-limit-days", "7")
    assert code == ExitCode.USAGE_ERROR
    assert "A run the server opened reads no scan the pipeline gives." in output
    assert "To check scans on your own machine, add --local." in " ".join(output.split())
    assert "image_scanner_requirements" not in output
    assert build.server.requests == []


def test_a_layout_of_two_platforms_with_a_trivy_report_keeps_each_manifest_with_its_own_digest(local: Scanned) -> None:
    layout, image, _ = two_platforms(local.tmp_path)
    code, output = local.build(
        "--image",
        f"{REPOSITORY}@{image}",
        "--image-layout",
        str(layout.folder),
        *scan("trivy", "osrelease_only_trivy.json"),
    )
    assert code == ExitCode.COVERAGE_GAP, output
    manifests = [ref for ref in local.record().evidence_refs if "/manifest-" in ref.ref_id]
    assert len(manifests) == 2
    for ref in manifests:
        assert ref.source is not None and ref.source.digest == ref.digest and ref.redaction_policy is None
        assert ref.ref_id == f"plan/scans/manifest-{ref.digest.removeprefix('sha256:')}.json"
        assert (local.out / ref.path).is_file()
    assert (
        verify_record(
            load_record(local.unit()),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_a_layout_manifest_with_a_value_the_policy_hides_exits_5_and_leaves_the_value_nowhere(local: Scanned) -> None:
    layout = Layout(local.tmp_path / "hidden-layout")
    manifest = layout.image("amd64", annotations={"note": "hunter2-hidden-value"})
    layout.name_image(manifest["digest"], MANIFEST_TYPE)
    config = local.project / ".iltero" / "config.yml"
    hiding = config.read_text(encoding="utf-8").replace("additional_paths: []", "additional_paths: [annotations.note]")
    assert "additional_paths: [annotations.note]" in hiding
    config.write_text(hiding, encoding="utf-8")
    single = local.tmp_path / "metadata.json"
    single.write_text(json.dumps(_single_metadata(manifest["digest"])), encoding="utf-8")
    code, output = local.build(
        "--image",
        f"{REPOSITORY}@{manifest['digest']}",
        "--build-metadata",
        str(single),
        "--image-layout",
        str(layout.folder),
    )
    assert code == ExitCode.INVALID_INPUT, output
    assert "holds a value or a key the record's redaction policy would hide" in output
    assert "hunter2-hidden-value" not in output
    assert not local.out.exists() or b"hunter2-hidden-value" not in every_byte_under(local.out)


def _single_metadata(image: str) -> dict[str, Any]:
    """The metadata file of a build that pushed the image ``image`` as one manifest."""
    document: dict[str, Any] = json.loads((IMAGE_FIXTURES / "buildx-metadata-single.json").read_bytes())
    document["containerimage.digest"] = image
    document["containerimage.descriptor"] |= {"digest": image}
    return document


@pytest.mark.parametrize(
    "option",
    [
        "--scanner-report",
        "--scanner-package-list",
        "--vulnerability-database-metadata",
        "--java-database-metadata",
        "--image-layout",
    ],
)
def test_a_scan_file_whose_name_a_record_cannot_hold_is_a_usage_error(local: Scanned, option: str) -> None:
    unholdable = local.tmp_path / "bad:name.json"
    unholdable.write_text("{}", encoding="utf-8")
    companions = {
        "--scanner-report": ("--scanner", "grype", "--scanner-report", str(unholdable)),
        "--scanner-package-list": (*scan("grype", "osrelease_only_grype.json"), option, str(unholdable)),
        "--vulnerability-database-metadata": (*scan("trivy", "osrelease_only_trivy.json"), option, str(unholdable)),
        "--java-database-metadata": (*scan("trivy", "osrelease_only_trivy.json"), option, str(unholdable)),
        "--image-layout": (option, str(unholdable)),
    }
    code, output = local.build("--image", local.image, *companions[option])
    assert code == ExitCode.USAGE_ERROR and "A record cannot name this file" in output, output
    assert not local.out.exists()


def test_a_scan_file_with_the_content_of_a_test_report_is_a_usage_error(local: Scanned) -> None:
    junit = IMAGE_FIXTURES / "junit-passing.xml"
    code, output = local.check("--test-report", str(junit), "--scanner", "grype", "--scanner-report", str(junit))
    assert code == ExitCode.USAGE_ERROR and "have the same content" in output, output
    assert not (local.unit() / "car.json").exists()


def test_a_gate_with_many_problems_names_three_and_counts_the_rest(
    local: Scanned, monkeypatch: pytest.MonkeyPatch
) -> None:
    problems = [Problem(f"where{number}", f"what{number}") for number in range(5)]
    monkeypatch.setattr(written_record_check, "kept_problems", lambda record, files, keys: problems)
    code, output = local.check(*GRYPE_AND_TRIVY)
    assert code == ExitCode.EVALUATOR_ERROR, output
    flat = " ".join(output.split())
    assert (
        "where0: what0. where1: what1. where2: what2. The CLI does not list 2 other problems." in flat
        and "where3" not in flat
    )
    assert not (local.unit() / "car.json").exists()


def test_a_kept_file_that_cannot_be_read_back_stops_the_gate_with_exit_4(
    local: Scanned, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreadable(record: object) -> object:
        raise InvalidInputError("a kept file is not what the record says")

    monkeypatch.setattr(written_record_check, "record_kept_files", unreadable)
    code, output = local.check(*GRYPE_AND_TRIVY)
    assert code == ExitCode.EVALUATOR_ERROR and "cannot read back" in " ".join(output.split())
    assert not (local.unit() / "car.json").exists()


def test_a_kept_input_larger_than_an_input_may_be_stops_the_pre_write_check(
    local: Scanned,
) -> None:
    """The server refuses an input over ``MAX_INPUT_BYTES``, so the CLI writes no record that keeps one."""
    code, output = local.check(*GRYPE_AND_TRIVY)
    assert code == ExitCode.COVERAGE_GAP, output
    record = load_record(local.unit())
    named = next(event.provenance.input_digest for event in record.car.events if event.provenance.input_digest)
    kept = next(ref for ref in record.car.evidence_refs if ref.digest == named)
    (local.out / kept.path).write_bytes(b" " * (MAX_INPUT_BYTES + 1))
    with pytest.raises(EvaluatorError, match="larger than an input may be"):
        written_record_check.check_written_record(
            record.document, out_dir=record.root, car_file=record.source, signing_keys_source=signing_keys_source()
        )
