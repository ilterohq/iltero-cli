"""``iltero evidence collect``: a scanner's report kept as evidence, read against the plan it scanned."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.iac.scanner_observations import ScannerObservations

from iltero import cli
from iltero.core.exit_codes import ExitCode
from iltero.version import __version__
from tests.conftest import FIXTURES, TERRAFORM_FIXTURES

CHECKOV = FIXTURES / "iac" / "scanners" / "checkov-terraform-plan.json"
PLAN = TERRAFORM_FIXTURES / "plan-create.json"


def _collect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *argv: str) -> int:
    # The command runs from a folder of its own. Its scratch folder is beside it, outside the working folder, and
    # under tmp_path, which on Windows is where the tests put the user's profile.
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    monkeypatch.chdir(work)
    workspace = ["--scratch-dir", str(tmp_path / "state")]
    monkeypatch.setattr(sys, "argv", ["iltero", *workspace, "evidence", "collect", *argv])
    return cli._run()


def test_the_plan_and_the_report_are_kept_and_the_results_resolve_to_the_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "out"
    code = _collect(tmp_path, monkeypatch, "checkov", str(CHECKOV), "--plan", str(PLAN), "--out", str(out))
    assert code == ExitCode.OK
    kept = ScannerObservations.model_validate(
        json.loads((out / "units" / "root" / "plan" / "checkov-observations.json").read_bytes())
    )
    plan_artifact = out / "units" / "root" / "artifacts" / ("sha256-" + kept.kept_plan_digest.removeprefix("sha256:"))
    report_artifact = out / "units" / "root" / "artifacts" / ("sha256-" + kept.report_digest.removeprefix("sha256:"))
    assert plan_artifact.exists() and report_artifact.exists()
    assert any(result.plan_address == "aws_db_instance.payments" for result in kept.results)


def test_a_report_needs_the_plan_it_scanned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code = _collect(tmp_path, monkeypatch, "checkov", str(CHECKOV), "--out", str(tmp_path / "out"))
    assert code == ExitCode.USAGE_ERROR


def test_a_scanner_this_cli_cannot_read_is_a_usage_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code = _collect(tmp_path, monkeypatch, "tfsec", str(CHECKOV), "--plan", str(PLAN), "--out", str(tmp_path / "out"))
    assert code == ExitCode.USAGE_ERROR


def test_a_manifest_names_every_kept_file_its_source_and_the_redaction_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "out"
    assert _collect(tmp_path, monkeypatch, "checkov", str(CHECKOV), "--plan", str(PLAN), "--out", str(out)) == 0
    manifest = json.loads((out / "units" / "root" / "plan" / "evidence-manifest.json").read_bytes())
    assert (manifest["apiVersion"], manifest["kind"]) == ("iltero.com/v1", "EvidenceCollection")
    assert manifest["collector"] == {"tool": "iltero", "version": __version__}
    refs = manifest["evidence_refs"]
    sources = [ref["source"]["name"] for ref in refs if ref["source"] is not None]
    assert sources == ["plan-create.json", CHECKOV.name, CHECKOV.name]
    assert refs[-1]["ref_id"] == "plan/redaction-policy.json"
    assert all(ref["collected_at"] == manifest["collected_at"] for ref in refs)
    for ref in refs:
        assert (out / ref["path"]).exists()


def test_a_report_of_another_plan_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Not one result is about a resource of the plan given, so the report was taken of another plan."""
    other = TERRAFORM_FIXTURES / "plan-move.json"
    code = _collect(
        tmp_path, monkeypatch, "checkov", str(CHECKOV), "--plan", str(other), "--out", str(tmp_path / "out")
    )
    assert code == ExitCode.INVALID_INPUT


def test_a_directory_that_holds_a_run_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recorded: Path
) -> None:
    """Collected files would land where the run keeps its own, and its record would no longer verify."""
    code = _collect(tmp_path, monkeypatch, "checkov", str(CHECKOV), "--plan", str(PLAN), "--out", str(recorded))
    assert code == ExitCode.USAGE_ERROR


def test_a_second_collection_into_the_same_directory_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first collection's manifest would be replaced, and its files would be listed nowhere."""
    out = tmp_path / "out"
    first = _collect(tmp_path, monkeypatch, "checkov", str(CHECKOV), "--plan", str(PLAN), "--out", str(out))
    second = _collect(tmp_path, monkeypatch, "checkov", str(CHECKOV), "--plan", str(PLAN), "--out", str(out))
    assert (first, second) == (ExitCode.OK, ExitCode.USAGE_ERROR)


def test_a_manifest_names_no_digest_of_a_file_it_keeps_only_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A collected folder is handed over as evidence. It keeps the plan and the report only redacted, so its manifest
    names each of them by its file name, and by no digest of the file as the pipeline gave it."""
    out = tmp_path / "out"
    assert _collect(tmp_path, monkeypatch, "checkov", str(CHECKOV), "--plan", str(PLAN), "--out", str(out)) == 0
    manifest = json.loads((out / "units" / "root" / "plan" / "evidence-manifest.json").read_bytes())
    entries = manifest["evidence_refs"]
    redacted = [entry for entry in entries if entry.get("redaction_policy") and entry.get("source")]
    assert redacted and all(entry["source"]["digest"] is None for entry in redacted), redacted
    written = b"".join(path.read_bytes() for path in out.rglob("*") if path.is_file())
    assert not [given for given in (PLAN, CHECKOV) if digest(given.read_bytes()).encode() in written]
