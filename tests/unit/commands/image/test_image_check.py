"""``iltero image check --stage plan`` without an evaluator: the record of the build is still written, and verifies.

The command reads what the build pushed and the files the pipeline gave about it, and keeps every file as it was
given. These tests run it as a local check: in a project that is not linked to a server, or with
``--local`` in one that is. The build run the server opens is tested in ``test_image_check_tracked``.
"""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest_of
from iltero_schemas.canonical import digest as digest_of_bytes
from iltero_schemas.change_types import ImageBuild
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.image.vulnerability_scans import ImageScan, VulnerabilityDatabase, VulnerabilityScans

from iltero import cli
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.markdown import render_markdown
from iltero.assurance.car.report.model import Facts, Paragraph
from iltero.assurance.car.stage_inputs import stage_inputs
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.run import plan_stage
from iltero.assurance.image import artifact_stage
from iltero.assurance.image.build.build_files import report_ref
from iltero.assurance.image.build.record_checks import build_line, image_line
from iltero.assurance.run.local_check import LOCAL_CHECK
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES, TERRAFORM_FIXTURES, git_project, rewrite_record
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.image.build.test_build_files import INDEX_IMAGE, PLATFORMS

# The name the record keeps the passing test report under: the digest of its content.
PASSING_REPORT_REF = report_ref(digest_of_bytes((IMAGE_FIXTURES / "junit-passing.xml").read_bytes()))

STARTERS = (
    "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN",
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD",
)
IMAGE = f"127.0.0.1:5000/acme/api:1.4.2@{INDEX_IMAGE}"
# The options of a build that pushed an index, with its metadata, attestation and a test report.
BUILD = (
    "--image",
    IMAGE,
    "--build-metadata",
    str(IMAGE_FIXTURES / "buildx-metadata-index.json"),
    "--image-index",
    str(IMAGE_FIXTURES / "image-index.json"),
    "--attestation",
    str(IMAGE_FIXTURES / "attestation-image.sigstore.json"),
    "--test-report",
    str(IMAGE_FIXTURES / "junit-passing.xml"),
)
Check = Callable[..., tuple[int, str]]


def _project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, linked: bool) -> Path:
    root = git_project(tmp_path / "project", *STARTERS, linked=linked)
    monkeypatch.chdir(root)
    monkeypatch.setattr(artifact_stage, "resolve_opa", lambda override: None)
    return root


@pytest.fixture
def check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Check:
    """Run the real entry point: ``image check --stage plan`` into ``tmp_path/out``, with the build's options."""

    def _check(*extra: str, build: tuple[str, ...] = BUILD) -> tuple[int, str]:
        argv = ["--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", "plan"]
        monkeypatch.setattr(sys, "argv", ["iltero", *argv, *build, "--out", str(tmp_path / "out"), *extra])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _check


def _record(tmp_path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    return document


class TestUnlinked:
    @pytest.fixture(autouse=True)
    def _unlinked(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _project(tmp_path, monkeypatch, linked=False)

    def test_without_an_evaluator_every_check_is_not_evaluated_and_the_record_verifies(
        self, tmp_path: Path, check: Check
    ) -> None:
        code, output = check()
        assert code == ExitCode.COVERAGE_GAP, output
        record = load_record(tmp_path / "out" / "units" / "root")
        assert (
            verify_record(
                record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
            ).problems
            == ()
        )
        assert {event.evaluation.status for event in record.car.events} == {"not_evaluated"}

    def test_each_input_carries_the_image_the_record_says_and_another_image_is_a_difference(
        self, tmp_path: Path, check: Check
    ) -> None:
        check()
        record = load_record(tmp_path / "out" / "units" / "root")
        assert stage_inputs(record) == []
        change = record.car.change
        assert isinstance(change, ImageBuild)
        other = change.model_copy(update={"platform_digests": [*change.platform_digests, "sha256:" + "e" * 64]})
        forged = dataclasses.replace(record, car=record.car.model_copy(update={"change": other}))
        assert {(difference.stage, difference.field) for difference in stage_inputs(forged)} == {("plan", "artifact")}

    def test_an_input_with_other_test_reports_than_the_kept_parts_is_a_difference(
        self, tmp_path: Path, check: Check
    ) -> None:
        check()
        record = load_record(tmp_path / "out" / "units" / "root")
        plan = record.car.stages[Stage.PLAN]
        ref = next(ref for ref in record.car.evidence_refs if ref.digest == plan.redaction.input.digest)
        parts = json.loads((tmp_path / "out" / ref.path).read_bytes())
        data = canonical_bytes({**parts, "tests": []})
        other = ref.model_copy(update={"digest": digest_of_bytes(data), "path": ref.path + ".other"})
        (tmp_path / "out" / other.path).write_bytes(data)
        redaction = plan.redaction.model_copy(
            update={"input": plan.redaction.input.model_copy(update={"digest": other.digest})}
        )
        car = record.car.model_copy(
            update={
                "stages": {**record.car.stages, Stage.PLAN: plan.model_copy(update={"redaction": redaction})},
                "evidence_refs": [*record.car.evidence_refs, other],
            }
        )
        forged = dataclasses.replace(record, car=car)
        assert {(difference.stage, difference.field) for difference in stage_inputs(forged)} == {("plan", "tests")}

    def test_kept_parts_that_do_not_hold_together_give_nothing_to_compare_inputs_with(
        self, tmp_path: Path, check: Check
    ) -> None:
        check()
        record = load_record(tmp_path / "out" / "units" / "root")
        kept = record.car.stages[Stage.PLAN].redaction.input.digest
        ref = next(ref for ref in record.car.evidence_refs if ref.digest == kept)
        (tmp_path / "out" / ref.path).write_bytes(b"{}")
        assert {(difference.stage, difference.field) for difference in stage_inputs(record)} == {
            ("plan", "tests"),
            ("plan", "vulnerability_findings"),
        }

    def test_two_test_reports_given_in_reverse_digest_order_are_kept_and_input_in_the_records_order(
        self, tmp_path: Path, check: Check
    ) -> None:
        passing = str(IMAGE_FIXTURES / "junit-passing.xml")
        mixed = str(IMAGE_FIXTURES / "junit-mixed.xml")
        # The passing report's digest sorts before the mixed report's, so the build is given the mixed one first.
        build = (*BUILD[:-2], "--test-report", mixed, "--test-report", passing)
        code, output = check(build=build)
        assert code == ExitCode.COVERAGE_GAP, output
        car = CAR.model_validate(_record(tmp_path))
        assert isinstance(car.change, ImageBuild)
        reports = car.change.reports
        assert [report.evidence_ref for report in reports] == sorted(report.evidence_ref for report in reports)
        assert [report.evidence_ref for report in reports][0] == PASSING_REPORT_REF
        ref = next(ref for ref in car.evidence_refs if ref.digest == car.stages[Stage.PLAN].redaction.input.digest)
        kept = json.loads((tmp_path / "out" / ref.path).read_bytes())
        assert [each["counts"] for each in kept["tests"]] == [
            report.counts.model_dump(mode="json") for report in reports
        ]
        assert [each["counts"]["tests"] for each in kept["tests"]] == [2, 5]

    def test_the_record_describes_the_image_the_build_pushed(self, tmp_path: Path, check: Check) -> None:
        check()
        car = CAR.model_validate(_record(tmp_path))
        change = car.change
        assert change.activity == "image_build" and car.subject.environment is None
        assert (change.image.repository, change.image.digest) == ("127.0.0.1:5000/acme/api", INDEX_IMAGE)
        assert change.image.tag_resolution is not None and change.image.tag_resolution.tag == "1.4.2"
        assert change.platform_digests == PLATFORMS
        assert change.index_evidence_ref == "plan/image-index.json"
        assert [(report.evidence_ref, report.format) for report in change.reports] == [(PASSING_REPORT_REF, "junit")]
        # No scan file was given and no image scanner is required.
        assert change.vulnerability_scans is None
        # The captured build was of a local folder, so its build tool names no commit.
        assert change.build_commit is None
        assert change.attestation is not None and change.attestation.verification == "not_verified"
        # A local check has no server to send the attestation to.
        assert change.attestation.sent_to_server is False
        assert car.expected_stages == [Stage.PLAN] and car.out_of_scope == []

    def test_the_record_keeps_what_the_plan_stage_redacted_under_its_digest(self, tmp_path: Path, check: Check) -> None:
        check()
        car = CAR.model_validate(_record(tmp_path))
        redacted = car.stages[Stage.PLAN].redaction
        ref = next(ref for ref in car.evidence_refs if ref.digest == redacted.input.digest)
        assert ref.ref_id == redacted.input.digest.replace("sha256:", "sha256-") and ref.source is None
        assert ref.redaction_policy == redacted.policy
        kept = json.loads((tmp_path / "out" / ref.path).read_bytes())
        assert digest_of(kept) == redacted.input.digest and set(kept) == {"artifact", "tests", "vulnerability_findings"}

    def test_every_file_the_pipeline_gave_is_kept_as_it_was_given(self, tmp_path: Path, check: Check) -> None:
        check()
        plan = tmp_path / "out" / "units" / "root" / "plan"
        kept = {
            "build-metadata.json": "buildx-metadata-index.json",
            "image-index.json": "image-index.json",
            "attestation.sigstore.json": "attestation-image.sigstore.json",
            PASSING_REPORT_REF.removeprefix("plan/"): "junit-passing.xml",
        }
        assert {name: (plan / name).read_bytes() for name in kept} == {
            name: (IMAGE_FIXTURES / given).read_bytes() for name, given in kept.items()
        }

    def test_every_evaluation_names_the_image_and_says_no_server_gave_its_reply(
        self, tmp_path: Path, check: Check
    ) -> None:
        check()
        provenances = [event["provenance"] for event in _record(tmp_path)["events"]]
        assert {provenance["served_by"] for provenance in provenances} == {"none"}
        checked = {"kind": "container_image", "repository": "127.0.0.1:5000/acme/api", "digest": INDEX_IMAGE}
        assert all(provenance["checked_content"] == checked for provenance in provenances)

    def test_the_run_is_named_by_the_image_and_running_again_gives_the_same_ids(
        self, tmp_path: Path, check: Check
    ) -> None:
        check()
        first = _record(tmp_path)
        run = json.loads((tmp_path / "out" / "run.json").read_bytes())
        assert run["units"]["root"]["content_digest"] == INDEX_IMAGE
        unit = json.loads((tmp_path / "out" / "units" / "root" / "unit.json").read_bytes())
        assert unit["image"] == {"repository": "127.0.0.1:5000/acme/api", "digest": INDEX_IMAGE}
        check()
        again = _record(tmp_path)
        assert (again["run"], again["metadata"]["uuid"]) == (first["run"], first["metadata"]["uuid"])

    def test_an_image_pushed_as_one_manifest_needs_no_index(self, tmp_path: Path, check: Check) -> None:
        single = json.loads((IMAGE_FIXTURES / "buildx-metadata-single.json").read_bytes())["containerimage.digest"]
        build = (
            "--image",
            f"127.0.0.1:5000/acme/worker:2.0.0@{single}",
            "--build-metadata",
            str(IMAGE_FIXTURES / "buildx-metadata-single.json"),
        )
        code, output = check(build=build)
        assert code == ExitCode.COVERAGE_GAP, output
        change = _record(tmp_path)["change"]
        assert (change["platform_digests"], change["index_evidence_ref"]) == ([], None)

    def test_an_image_pushed_as_an_index_without_its_index_is_a_usage_error(self, check: Check) -> None:
        build = tuple(part for part in BUILD if part not in ("--image-index", str(IMAGE_FIXTURES / "image-index.json")))
        code, output = check(build=build)
        assert code == ExitCode.USAGE_ERROR and "Give --image-index" in " ".join(output.split())

    def test_an_attestation_about_another_artifact_is_refused(self, check: Check) -> None:
        build = tuple(
            str(IMAGE_FIXTURES / "attestation.sigstore.json")
            if part.endswith("attestation-image.sigstore.json")
            else part
            for part in BUILD
        )
        code, output = check(build=build)
        assert code == ExitCode.INVALID_INPUT and "names the image's own digest" in output

    def test_another_commit_is_another_run(self, tmp_path: Path, check: Check) -> None:
        check()
        first = _record(tmp_path)["run"]["id"]
        home = str(tmp_path / "home")
        isolated = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull, "HOME": home}
        author = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(
            ["git", *author, "commit", "-q", "--allow-empty", "-m", "two"],
            check=True,
            capture_output=True,
            env=isolated,
        )
        check("--out", str(tmp_path / "out-two"))
        again = json.loads((tmp_path / "out-two" / "units" / "root" / "car.json").read_bytes())["run"]["id"]
        assert again != first


def test_upload_in_a_project_that_is_not_linked_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    code, output = check("--upload")
    assert code == ExitCode.USAGE_ERROR and "--upload requires a server" in " ".join(output.split())
    assert not (tmp_path / "out").exists()


class TestLinked:
    @pytest.fixture(autouse=True)
    def _linked(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _project(tmp_path, monkeypatch, linked=True)

    def test_outside_ci_a_linked_project_is_refused_and_told_about_local(self, tmp_path: Path, check: Check) -> None:
        code, output = check()
        assert code == ExitCode.USAGE_ERROR and "add --local" in output
        assert not (tmp_path / "out").exists()

    def test_with_local_the_check_runs_and_says_it_is_a_local_check(self, check: Check) -> None:
        code, output = check("--local")
        assert code == ExitCode.COVERAGE_GAP, output
        assert " ".join(LOCAL_CHECK.split()) in " ".join(output.split())

    def test_with_local_the_upload_is_refused(self, check: Check) -> None:
        code, output = check("--local", "--upload")
        assert code == ExitCode.USAGE_ERROR and "--upload" in output

    def test_with_local_in_a_ci_job_a_pull_request_did_not_start_it_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, check: Check
    ) -> None:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
        code, output = check("--local")
        assert code == ExitCode.USAGE_ERROR and "A pull request did not start this job" in " ".join(output.split())


def test_an_image_check_into_an_iac_check_s_out_is_refused_and_says_why(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    monkeypatch.setattr(plan_stage, "resolve_opa", lambda override: None)
    plan = str(TERRAFORM_FIXTURES / "plan-create.json")
    argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", plan]
    monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out")])
    cli._run()
    code, output = check()
    assert code == ExitCode.INVALID_INPUT and "an image check each require their own --out" in " ".join(output.split())


def _forged(car: dict[str, Any], change: Callable[[dict[str, Any]], None]) -> None:
    """Change the record's image and repair the digest the plan stage counts it by, as a forger would."""
    change(car["change"])
    source_digest = digest_of(car["change"])
    for coverage in (car["stages"]["plan"]["coverage"], car["coverage"]):
        coverage["subjects_in_scope"]["source_digest"] = source_digest


@pytest.mark.parametrize(
    ("change", "where"),
    [
        (
            lambda change: change.update(platform_digests=[PLATFORMS[1], "sha256:" + "f" * 64]),
            "change.platform_digests",
        ),
        (lambda change: change["image"]["tag_resolution"].update(tag="9.9.9"), "change.image"),
    ],
    ids=["a platform the index does not list", "a tag the metadata file does not name"],
)
def test_a_record_whose_image_the_kept_files_do_not_support_fails_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check, change: Callable[[dict[str, Any]], None], where: str
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    check()
    unit = tmp_path / "out" / "units" / "root"
    rewrite_record(unit, lambda car: _forged(car, change))
    problems = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert where in {problem.where for problem in problems}, problems


def _swap_kept_file(unit: Path, car: dict[str, Any], ref_id: str, data: bytes) -> None:
    """Replace a file the record keeps, and repair its line in the evidence register, as a forger would."""
    for ref in car["evidence_refs"]:
        if ref["ref_id"] == ref_id:
            (unit.parent.parent / ref["path"]).write_bytes(data)
            ref["digest"], ref["size_bytes"] = digest_of_bytes(data), len(data)
            if ref["source"] is not None:
                ref["source"]["digest"] = ref["digest"]


def test_an_attestation_swapped_for_one_about_another_artifact_fails_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    check()
    unit = tmp_path / "out" / "units" / "root"
    other = (IMAGE_FIXTURES / "attestation.sigstore.json").read_bytes()
    rewrite_record(unit, lambda car: _swap_kept_file(unit, car, "plan/attestation.sigstore.json", other))
    problems = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert "change.attestation.evidence_ref" in {problem.where for problem in problems}, problems


def test_an_index_dropped_while_the_metadata_says_one_was_pushed_fails_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    check(build=BUILD)
    unit = tmp_path / "out" / "units" / "root"

    def dropped(car: dict[str, Any]) -> None:
        _forged(car, lambda change: change.update(platform_digests=[], index_evidence_ref=None))
        car["evidence_refs"] = [ref for ref in car["evidence_refs"] if ref["ref_id"] != "plan/image-index.json"]

    rewrite_record(unit, dropped)
    problems = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert "change.index_evidence_ref" in {problem.where for problem in problems}, problems


def test_the_build_line_says_no_vulnerability_scan_was_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    check()
    line = build_line(load_record(tmp_path / "out" / "units" / "root"))
    assert line.endswith("the record keeps no vulnerability scan")


def _with_scans(record: Record, *scans: ImageScan) -> Record:
    """``record`` as if its build named ``scans``. The contract refuses a record with scans today, so they are built
    without its checks; only what the code under test reads is filled."""
    scanned = VulnerabilityScans.model_construct(scans=list(scans))
    change = record.car.change.model_copy(update={"vulnerability_scans": scanned})
    return dataclasses.replace(record, car=record.car.model_copy(update={"change": change}))


def test_the_build_line_counts_the_platform_images_a_scan_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    check()
    record = _with_scans(
        load_record(tmp_path / "out" / "units" / "root"),
        # The other platform image has no scan at all; it still counts.
        ImageScan.model_construct(platform_digest=PLATFORMS[0], scan_read=True),
    )
    assert build_line(record).endswith("1 of 2 platform images read by a vulnerability scan")


def test_the_files_of_a_build_s_scans_are_given_to_the_contract_by_their_register_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check
) -> None:
    """Each scan names its files by their register entries. The kept files hand each one over, as its bytes, under
    the field the contract reads it from. Files the run kept for other reasons stand in for the scan's files."""
    _project(tmp_path, monkeypatch, linked=False)
    check()
    record = load_record(tmp_path / "out" / "units" / "root")
    refs = {ref.ref_id: ref for ref in record.car.evidence_refs}
    report, manifest, counts, metadata = (
        "plan/attestation.sigstore.json",
        "plan/build-metadata.json",
        PASSING_REPORT_REF,
        "plan/image-index.json",
    )
    scan = ImageScan.model_construct(
        report_evidence_ref=report,
        platform_manifest_evidence_ref=manifest,
        package_counts_evidence_ref=counts,
        databases=[VulnerabilityDatabase.model_construct(metadata_evidence_ref=metadata)],
    )
    files = record_kept_files(_with_scans(record, scan))

    def kept(ref_id: str) -> dict[str, bytes]:
        return {refs[ref_id].digest: (tmp_path / "out" / refs[ref_id].path).read_bytes()}

    assert files.reports == kept(report)
    assert files.platform_manifests == kept(manifest)
    assert files.package_counts == kept(counts)
    assert files.vulnerability_database_metadata == kept(metadata)
    assert files.image_indexes == kept("plan/image-index.json")


def test_a_build_s_report_describes_its_image_and_build_as_record_verify_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    check()
    record = load_record(tmp_path / "out" / "units" / "root")
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    assert report.verified
    sections = {section.question: section.blocks for section in report.sections}
    (facts,) = [block for block in sections["What change was evaluated?"] if isinstance(block, Facts)]
    rows = dict(facts.rows)
    assert (rows["Image"], rows["Build"]) == (image_line(record.car), build_line(record))
    assert "Infrastructure tool" not in rows
    happened = [block.text for block in sections["What happened?"] if isinstance(block, Paragraph)]
    assert "A build deploys nothing. A deployment of its image has a record of its own." in happened
    assert "A build deploys nothing" in render_markdown(report)


@pytest.mark.parametrize("format_name", ["markdown", "html", "sarif"])
def test_record_report_writes_a_build_s_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check, format_name: str
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    check()
    unit = tmp_path / "out" / "units" / "root"
    argv = ["iltero", "record", "report", str(unit), "--format", format_name, "--out", str(tmp_path / "reports")]
    monkeypatch.setattr(sys, "argv", argv)
    assert cli._run() == ExitCode.OK


def test_with_format_json_stdout_carries_one_object_with_the_build_s_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    argv = ["--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", "plan", *BUILD]
    monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out"), "--format", "json"])
    code = cli._run()
    document = json.loads(capsys.readouterr().out)
    assert code == ExitCode.COVERAGE_GAP == document["exit_code"]
    assert (document["stage"], document["outcome"], document["store"], document["upload"]) == (
        "plan",
        "incomplete",
        None,
        None,
    )
    assert document["record"] == str(tmp_path / "out" / "units" / "root" / "car.json")


def test_a_build_check_in_a_project_without_a_link_warns_when_the_job_names_a_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: Check
) -> None:
    _project(tmp_path, monkeypatch, linked=False)
    monkeypatch.setenv("ILTERO_API_URL", "https://iltero.example.com/v1")
    _, output = check()
    assert "ILTERO_API_URL names a server, but this check does not use it" in " ".join(output.split())
    summary = json.loads((tmp_path / "out" / "units" / "root" / "plan" / "summary.json").read_bytes())
    assert summary["environment"] is None and "Environment:" not in output
