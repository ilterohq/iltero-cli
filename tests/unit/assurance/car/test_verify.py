"""Verification checks the record against its files and against itself, and says how far that goes."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys

from iltero.assurance.car.change import DOES_NOT_APPLY, not_shown
from iltero.assurance.car.claims import ALL_COMPILED, CLAIMS, NO_SIGNER, NOT_ESTABLISHED, NOT_SIGNED, Claim
from iltero.assurance.car.loaded_record import Problem, load_record
from iltero.assurance.car.record_package import (
    CAR_FILE,
    MANIFEST_FILE,
    read_record,
    record_package_name,
    write_record_package,
)
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.render import VERIFY_FAILED, VERIFY_HELD_NO_MANIFEST, render_text
from iltero.assurance.car.verified import VerifyReport, verify_record
from iltero.assurance.car.vulnerability_notes import NO_NOTES
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.conftest import rewrite_record
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.cited_scan_deploy import COUNTS_PATH, GRYPE_REPORT_PATH, write_scanned_deploy


def _verify(target: Path) -> VerifyReport:
    return verify_record(
        load_record(target), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )


def _write(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_bytes(document))


def _tamper(path: Path, edit: dict[str, Any]) -> None:
    document = json.loads(path.read_bytes())
    document.update(edit)
    path.write_bytes(canonical_bytes(document))


def _claims(report: object) -> dict[str, str]:
    return {claim.key: claim.value for claim in report.claims}  # type: ignore[attr-defined]


def test_a_record_and_its_files_verify(recorded: Path) -> None:
    report = _verify(recorded / "units" / "root")
    assert report.problems == () and report.exit_code is ExitCode.OK
    assert [claim.key for claim in report.claims] == [key for key, _ in CLAIMS]
    claims = _claims(report)
    assert claims["signed_by"] == NO_SIGNER
    assert claims["record_integrity"] == NOT_SIGNED
    missing = "STAGES MISSING — the record holds no run of these expected stages: post_deploy"
    assert claims["completeness"].startswith(missing)
    # No evaluator ran, so the plan stage made no required check, and the evidence says why.
    assert claims["evidence_status"].startswith("HAS GAPS — at the plan stage, ")
    assert "(required_checks_not_evaluated)" in claims["evidence_status"]
    assert claims["assertion_results"].startswith("NOT RE-RUN BY VERIFY")


def test_the_same_record_verifies_as_a_loose_file_and_as_a_record_package(recorded: Path, tmp_path: Path) -> None:
    unit = recorded / "units" / "root"
    car, document = read_record(unit / CAR_FILE)
    assert _verify(unit / CAR_FILE).exit_code is ExitCode.OK
    bundle = write_record_package(car, source_root=recorded, dest=tmp_path / record_package_name(car))
    report = _verify(bundle.directory)
    assert report.problems == () and report.exit_code is ExitCode.OK


def test_a_record_that_does_not_keep_the_redaction_policy_its_stages_name_fails(recorded: Path) -> None:
    unit = recorded / "units" / "root"
    refs = json.loads((unit / CAR_FILE).read_bytes())["evidence_refs"]
    _tamper(unit / CAR_FILE, {"evidence_refs": [ref for ref in refs if ref["ref_id"] != "plan/redaction-policy.json"]})
    report = _verify(unit)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert [problem.where for problem in report.problems] == ["evidence_refs"]
    assert "does not keep the redaction policy" in report.problems[0].message


def test_a_flipped_byte_in_a_cited_file_fails(recorded: Path) -> None:
    unit = recorded / "units" / "root"
    artifact = next((unit / "artifacts").iterdir())
    artifact.write_bytes(artifact.read_bytes().replace(b"true", b"fals", 1))
    report = _verify(unit)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert any("does not match the digest" in str(problem) for problem in report.problems)
    claims = _claims(report)
    assert claims["record_integrity"].startswith("FAILED")
    assert "Nothing the record says is established" in claims["record_integrity"]
    # Nothing the record says about itself is claimed once it does not hold together.
    assert claims["evidence_status"] == claims["coverage"] == claims["completeness"] == NOT_ESTABLISHED
    assert claims["signed_by"] == NO_SIGNER


def test_a_cited_file_that_is_missing_fails(recorded: Path) -> None:
    unit = recorded / "units" / "root"
    next((unit / "plan" / "contexts").iterdir()).unlink()
    report = _verify(unit)
    assert any("cannot be read" in str(problem) for problem in report.problems), report.problems
    assert report.exit_code is ExitCode.INTEGRITY_FAILED


def test_a_record_that_leaves_out_a_field_the_contract_writes_fails(recorded: Path) -> None:
    car_file = recorded / "units" / "root" / CAR_FILE
    subject = json.loads(car_file.read_bytes())["subject"]
    source = {key: value for key, value in subject["source"].items() if key != "pull_request"}
    _tamper(car_file, {"subject": {**subject, "source": source}})
    report = _verify(recorded / "units" / "root")
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    (problem,) = [problem for problem in report.problems if problem.where.startswith("subject")]
    assert problem.where == "subject.source.pull_request"
    assert str(problem) == "subject.source.pull_request: is not written as the contract writes the record"


def test_a_change_whose_digest_is_not_over_the_units_plan_is_an_integrity_failure(recorded: Path) -> None:
    car_file = recorded / "units" / "root" / CAR_FILE
    change = json.loads(car_file.read_bytes())["change"]
    _tamper(car_file, {"change": {**change, "digest": "sha256:" + "c" * 64}})
    report = _verify(recorded / "units" / "root")
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert ("change.digest", "is not the digest of the change type, unit, environment and plan") in [
        (problem.where, problem.message) for problem in report.problems
    ]


def test_a_record_moved_to_another_environment_no_longer_matches_its_change_digest(recorded: Path) -> None:
    """An approval binds to the change digest, which covers the environment, so it cannot follow the record."""
    car_file = recorded / "units" / "root" / CAR_FILE
    subject = json.loads(car_file.read_bytes())["subject"]
    assert subject["environment"]["name"] != "elsewhere"
    _tamper(car_file, {"subject": {**subject, "environment": {**subject["environment"], "name": "elsewhere"}}})
    report = _verify(recorded / "units" / "root")
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert ("change.digest", "is not the digest of the change type, unit, environment and plan") in [
        (problem.where, problem.message) for problem in report.problems
    ]


@pytest.mark.parametrize("flag", ["complete", "applyable", "tool_version"])
def test_a_plan_fact_written_as_null_is_not_a_record_this_version_reads(recorded: Path, flag: str) -> None:
    car_file = recorded / "units" / "root" / CAR_FILE
    change = json.loads(car_file.read_bytes())["change"]
    _tamper(car_file, {"change": {**change, "plan": {**change["plan"], flag: None}}})
    with pytest.raises(
        InvalidInputError, match=f"This version of the CLI cannot read this record. change.iac_change.plan.{flag}"
    ):
        _verify(recorded / "units" / "root")


def test_a_change_digest_written_as_null_is_not_a_record_this_version_reads(recorded: Path) -> None:
    car_file = recorded / "units" / "root" / CAR_FILE
    change = json.loads(car_file.read_bytes())["change"]
    _tamper(car_file, {"change": {**change, "digest": None}})
    with pytest.raises(
        InvalidInputError, match="This version of the CLI cannot read this record. change.iac_change.digest"
    ):
        _verify(recorded / "units" / "root")


def test_an_edited_verdict_or_id_fails(recorded: Path) -> None:
    unit = recorded / "units" / "root"
    car_file = unit / CAR_FILE
    original = car_file.read_bytes()
    passed = {"value": "met", "reason": None, "computed_from": "status_counts", "stage": None}
    stages, metadata = json.loads(original)["stages"], json.loads(original)["metadata"]
    edited_stage = {**stages, "plan": {**stages["plan"], "verdict": passed}}
    combined = {"value": "met", "reason": None, "computed_from": "stage_precedence", "stage": "plan"}
    for edit, message in (
        # The stage and the top level edited alike: the stage's own coverage does not produce that verdict.
        ({"verdict": combined, "stages": edited_stage}, "stages.plan.verdict"),
        # The top level alone: it is not the stages combined.
        ({"verdict": combined}, "verdict"),
        ({"metadata": {**metadata, "uuid": "00000000-0000-5000-8000-00000000beef"}}, "metadata.uuid"),
    ):
        _tamper(car_file, edit)
        report = _verify(unit)
        assert report.exit_code is ExitCode.INTEGRITY_FAILED
        assert any(problem.where == message for problem in report.problems), (edit, report.problems)
        car_file.write_bytes(original)
    assert _verify(unit).exit_code is ExitCode.OK


@pytest.mark.parametrize(
    ("field", "value", "where"),
    [
        ("status_counts", {}, "stages.plan.coverage"),
        (
            "evidence_status",
            {"value": "has_gaps", "reasons": [{"reason": "plan_not_complete", "stage": None, "detail": "x"}]},
            "stages.plan.evidence_status",
        ),
    ],
    ids=["a stage's counts", "a stage's status"],
)
def test_an_edited_stage_value_is_tampering(recorded: Path, field: str, value: dict[str, Any], where: str) -> None:
    """A value the reader recomputes is an integrity failure, not a record it cannot read."""
    unit = recorded / "units" / "root"
    car = json.loads((unit / CAR_FILE).read_bytes())
    stage = car["stages"]["plan"]
    if field == "status_counts":
        counts = stage["coverage"]["status_counts"]  # one check moved to another status: the sum still holds
        moved = next(status for status, count in counts.items() if count)
        other = next(status for status in counts if status != moved)
        counts[moved], counts[other] = counts[moved] - 1, counts[other] + 1
    else:
        stage[field] = value
    _tamper(unit / CAR_FILE, {"stages": car["stages"]})
    report = _verify(unit)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert where in [problem.where for problem in report.problems]


def test_a_pre_deploy_stage_without_the_apply_job_s_checks_is_an_input_error(recorded: Path) -> None:
    """A pre-deploy stage that reports none of the apply job's built-in checks is refused, never a crash."""
    unit = recorded / "units" / "root"
    car = json.loads((unit / CAR_FILE).read_bytes())
    later = {**car["stages"]["plan"], "stage": "pre_deploy"}
    later["events"] = {**later["events"], "count": 0}
    # Only a run the server opened has a pre-deploy stage.
    served = {
        "run": {**car["run"], "opened_by": "server"},
        "expected_stages": ["plan", "pre_deploy", *car["expected_stages"][1:]],
        "out_of_scope": [item for item in car["out_of_scope"] if item["stage"] != "pre_deploy"],
    }
    _tamper(unit / CAR_FILE, {"stages": {**car["stages"], "pre_deploy": later}, **served})
    with pytest.raises(InvalidInputError, match="is evaluated once, at the pre_deploy stage, once it has reported"):
        _verify(unit)


def test_only_verify_reads_a_record_without_the_recomputed_checks() -> None:
    """A reader with the flag set must act on what it recomputes; only the loader that verify reads with uses it."""
    package = Path(__file__).resolve().parents[4] / "iltero"
    readers = {
        path.relative_to(package).as_posix()
        for path in package.rglob("*.py")
        if "read_record_to_verify" in path.read_text(encoding="utf-8")
    }
    assert readers == {"assurance/car/record_package.py", "assurance/car/loaded_record.py"}


def test_every_command_that_loads_a_record_unchecked_verifies_it() -> None:
    """``load_record`` leaves the integrity checks to ``verify_record``; only modules that call it may load one.

    ``loaded_record.py`` defines ``load_record`` and calls nothing.
    """
    package = Path(__file__).resolve().parents[4] / "iltero"
    loaders = {
        path.relative_to(package).as_posix(): path.read_text(encoding="utf-8")
        for path in package.rglob("*.py")
        if "load_record(" in path.read_text(encoding="utf-8") and path.name != "loaded_record.py"
    }
    assert set(loaders) == {
        "assurance/car/replay.py",
        "assurance/car/run_list/check.py",
        "assurance/run/prior.py",
        "commands/record.py",
    }
    assert all("verify_record(" in text or "check_record(" in text for text in loaders.values())
    flagged = {path for path in package.rglob("*.py") if "SKIP_INTEGRITY_CHECKS" in path.read_text(encoding="utf-8")}
    assert {path.relative_to(package).as_posix() for path in flagged} == {"assurance/car/record_package.py"}


def test_a_top_level_that_is_not_its_stages_combined_is_tampering(recorded: Path) -> None:
    unit = recorded / "units" / "root"
    car = json.loads((unit / CAR_FILE).read_bytes())
    # A coverage no stage reported: the record claims it was sampled.
    _tamper(unit / CAR_FILE, {"coverage": {**car["coverage"], "sampled": True}})
    report = _verify(unit)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert [problem.where for problem in report.problems] == ["coverage"]


def test_events_that_differ_from_the_record_fail(recorded: Path) -> None:
    unit = recorded / "units" / "root"
    events_file = unit / "plan" / "events.json"
    events = json.loads(events_file.read_bytes())
    events["events"] = events["events"][:-1]
    events_file.write_bytes(canonical_bytes(events))
    report = _verify(unit)
    # The digest no longer matches either, so both the file and the events are reported.
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert any("digest" in str(problem) for problem in report.problems)


def test_an_unreferenced_file_in_a_bundle_is_reported_but_does_not_fail(recorded: Path, tmp_path: Path) -> None:
    car, document = read_record(recorded / "units" / "root" / CAR_FILE)
    bundle = write_record_package(car, source_root=recorded, dest=tmp_path / record_package_name(car))
    (bundle.directory / "artifacts" / "sha256-extra").write_bytes(b"{}")
    report = _verify(bundle.directory)
    assert report.problems == () and report.exit_code is ExitCode.OK
    assert report.notes[0] == "UNREFERENCED artifacts/sha256-extra"


def test_a_bundle_whose_manifest_disagrees_with_a_file_fails(recorded: Path, tmp_path: Path) -> None:
    car, document = read_record(recorded / "units" / "root" / CAR_FILE)
    bundle = write_record_package(car, source_root=recorded, dest=tmp_path / record_package_name(car))
    manifest = json.loads((bundle.directory / MANIFEST_FILE).read_bytes())
    name = next(iter(manifest["files"]))
    manifest["files"][name] = "sha256:" + "0" * 64
    (bundle.directory / MANIFEST_FILE).write_bytes(canonical_bytes(manifest))
    report = _verify(bundle.directory)
    assert any("the manifest gives it" in str(problem) for problem in report.problems)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"apiVersion": "something/else"}, "apiVersion"),
        ({"apiVersion": "iltero.com/v1", "kind": "ChangeAssuranceRecord"}, "metadata: Field required"),
        ({"apiVersion": "iltero.com/v1", "kind": "ChangeAssuranceRecord", "unknown": 1}, "metadata: Field required"),
    ],
    ids=["wrong version", "incomplete", "with an unknown key"],
)
def test_a_document_that_is_not_a_record_this_version_reads_is_an_input_error(
    tmp_path: Path, document: dict[str, Any], message: str
) -> None:
    _write(tmp_path / CAR_FILE, document)
    with pytest.raises(InvalidInputError, match=f"This version of the CLI cannot read this record.*{message}"):
        _verify(tmp_path)


def test_a_record_claiming_more_than_this_build_writes_is_refused(recorded: Path) -> None:
    """A record that says it is policy-enforced, or signed, is not one this build can read at all."""
    car_file = recorded / "units" / "root" / CAR_FILE
    for edit in ({"trust_level": "policy_enforced"}, {"integrity": {"scheme": "file_digests", "signature": "x"}}):
        _tamper(car_file, edit)
        with pytest.raises(InvalidInputError, match="This version of the CLI cannot read this record"):
            _verify(recorded / "units" / "root")


def test_a_record_of_compiled_rules_only_says_so(recorded: Path) -> None:
    """Every rule in this record came from an assertion, so the claim says the record can be derived again."""
    assert _claims(_verify(recorded / "units" / "root"))["policy_source"] == ALL_COMPILED


def test_an_index_that_disagrees_with_the_events_about_a_rule_is_refused(recorded_with_own_rule: Path) -> None:
    """A rule the index calls hand-written and the events call compiled is a record contradicting itself.

    The weaker path is the one for code nobody compiled: it binds the file
    that was kept rather than the module a compiler produced. A forger who
    moved a compiled rule onto it would repair every digest, so the two
    statements about the rule are compared with each other.
    """
    unit = recorded_with_own_rule / "units" / "root"
    _edit_index_entry(unit, lambda entry: not entry["id"].startswith("ILT."), {"assertion_source": "custom_rego"})
    report = _verify(unit)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert any("disagrees with itself about how this rule was written" in str(p) for p in report.problems)


@pytest.mark.parametrize(
    ("edit", "where", "message"),
    [
        (
            {"version": "9.9.9"},
            "STARTER",
            "is at version 9.9.9, and the installed iltero-schemas ships version 1.0.0",
        ),
        (
            {"compiled_digest": "sha256:" + "0" * 64},
            "STARTER",
            "is not the document or the program the installed iltero-schemas ships under this id and version",
        ),
        (
            {"assertion_source": "custom_rego"},
            "STARTER",
            "the record disagrees with itself about how this rule was written",
        ),
    ],
    ids=["another version", "another program", "written by hand"],
)
def test_a_starter_that_is_not_the_shipped_one_is_refused(
    recorded: Path, edit: dict[str, str], where: str, message: str
) -> None:
    """A record cannot present a check Iltero did not write under Iltero's name, even with every digest repaired."""
    unit = recorded / "units" / "root"
    starter = _edit_index_entry(unit, lambda entry: entry["id"].startswith("ILT.IAC.RESOURCE."), edit)
    report = _verify(unit)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert Problem(starter if where == "STARTER" else where, message) in report.problems


def test_an_index_that_does_not_list_the_assertions_the_events_name_is_refused(recorded: Path) -> None:
    """Renaming a starter in the index alone would hide it from the shipped-starter check, so the two must agree."""
    unit = recorded / "units" / "root"
    _edit_index_entry(
        unit,
        lambda entry: entry["id"].startswith("ILT.IAC.RESOURCE."),
        {"id": "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "assertion_source": "local"},
    )
    report = _verify(unit)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert Problem("stages.plan.assertions", "the index does not list the assertions the events name") in (
        report.problems
    )


def _edit_index_entry(unit: Path, chosen: Callable[[dict[str, Any]], bool], edit: dict[str, Any]) -> str:
    """Edit the plan index's first entry that ``chosen`` picks, repair every digest that names the index, and return
    the entry's id."""
    index_file = unit / "plan" / "assertions" / "compiled.json"
    index = json.loads(index_file.read_bytes())
    entry = next(each for each in index["assertions"] if chosen(each))
    entry.update(edit)
    index_bytes = (json.dumps(index, indent=2, sort_keys=True) + "\n").encode("utf-8")
    index_file.write_bytes(index_bytes)

    def repair(car: dict[str, Any]) -> None:
        for ref in car["evidence_refs"]:
            if ref["ref_id"] == f"plan/{index_file.name}":
                ref["digest"], ref["size_bytes"] = digest(index_bytes), len(index_bytes)
        car["stages"]["plan"]["assertions"]["digest"] = digest(index_bytes)

    rewrite_record(unit, repair)
    return str(entry["id"])


def test_a_line_about_another_kind_of_change_is_left_out_of_the_text_report(
    recorded: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    image = Claim("image", "Image", not_shown("an image build", "iac_change"))
    deployment = Claim("deployment", "Deployment", "3 changes: 3 applied")
    render_text(dataclasses.replace(_verify(recorded / "units" / "root"), claims=(image, deployment)), NO_NOTES)
    out = capsys.readouterr().out
    assert "Deployment" in out and "Image" not in out and DOES_NOT_APPLY not in out


def test_the_text_report_says_first_whether_the_record_verified(
    recorded: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    held = dataclasses.replace(_verify(recorded / "units" / "root"), source=Path("car.json"), claims=())
    render_text(held, NO_NOTES)
    assert capsys.readouterr().out.splitlines()[0] == VERIFY_HELD_NO_MANIFEST
    failed = dataclasses.replace(held, problems=(Problem("car.json", "changed"), Problem("plan.json", "missing")))
    render_text(failed, NO_NOTES)
    assert capsys.readouterr().out.splitlines()[0] == VERIFY_FAILED.format(problems="2 problems")


def test_verify_of_a_deploy_that_cites_scans_reports_no_missing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, vector_signing_keys())
    report = _verify(write_scanned_deploy(tmp_path))
    assert report.problems == () and report.exit_code is ExitCode.OK


CITED_SCAN = "change.build.vulnerability_scans.0.scans.0"


def _problem_at(report: VerifyReport, where: str) -> bool:
    return any(str(problem).startswith(f"{where}:") for problem in report.problems)


def test_verify_of_a_deploy_whose_cited_report_was_altered_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, vector_signing_keys())
    record = write_scanned_deploy(tmp_path)
    cited_report = tmp_path / GRYPE_REPORT_PATH
    cited_report.write_bytes(cited_report.read_bytes().replace(b"grype", b"grypf", 1))
    report = _verify(record)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert any("does not match the digest" in str(problem) for problem in report.problems)
    assert _problem_at(report, f"{CITED_SCAN}.report")


def test_verify_of_a_deploy_whose_cited_file_is_absent_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    trust_keys(monkeypatch, vector_signing_keys())
    record = write_scanned_deploy(tmp_path)
    (tmp_path / COUNTS_PATH).unlink()
    report = _verify(record)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert _problem_at(report, f"{CITED_SCAN}.package_counts")


def test_verify_of_a_deploy_whose_cited_scan_names_another_database_build_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, vector_signing_keys())
    record = write_scanned_deploy(tmp_path)
    document = json.loads(record.read_bytes())
    document["change"]["build"]["vulnerability_scans"][0]["scans"][0]["databases"][0]["built"] = "2026-11-01T00:00:00Z"
    record.write_bytes(canonical_bytes(document))
    report = _verify(record)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert _problem_at(report, f"{CITED_SCAN}.databases.0")
