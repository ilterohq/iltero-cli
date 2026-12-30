"""``iltero doctor``: a report, plain or JSON, exiting 0 only when an evaluation could run."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.opa import OPA_RELEASE_PIN
from typer.testing import CliRunner

from iltero.assurance import health as health_mod
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.cli import app
from iltero.core.exceptions import EvaluatorError, IlteroError, IntegrityError
from iltero.core.process_isolation import isolation_available
from iltero.core.subprocess import MEMORY_LIMIT_KIND, memory_limit_enforceable

runner = CliRunner()


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(health_mod, "reported_version", lambda binary, scratch: OPA_RELEASE_PIN.version)
    monkeypatch.setattr(health_mod, "locate", lambda name: Path("/usr/bin/git"))


def _verified(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = OpaBinary(path=Path("/x/opa"), sha256="ab" * 32, version=OPA_RELEASE_PIN.version, source="vendored")
    monkeypatch.setattr(health_mod, "resolve_opa", lambda override: binary)


def _rows(text: str) -> list[tuple[str, str]]:
    """The table as (item, value) pairs; rich wraps a long value, so each row is read to its end."""
    rows: list[tuple[str, str]] = []
    for line in text.splitlines():
        parts = [part.strip() for part in line.split("  ") if part.strip()]
        if len(parts) >= 2 and not line.startswith(("┏", "┡", "└", "│ Item")):
            rows.append((parts[0], " ".join(parts[1:])))
        elif rows and len(parts) == 1:
            rows[-1] = (rows[-1][0], f"{rows[-1][1]} {parts[0]}".strip())
    return rows


def test_json_report_and_exit_0_when_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    _verified(monkeypatch)
    result = runner.invoke(app, ["doctor", "--format", "json"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["ready"] is True
    assert report["evaluator"]["verified"] is True and report["evaluator"]["source"] == "vendored"
    assert report["filesystem_hardening"] in ("posix", "windows_profile_acl")
    assert report["program_isolation"] is isolation_available()
    cap = report["evaluator"]["memory_limit"]
    assert cap["enforceable"] is memory_limit_enforceable()


def test_the_table_says_the_hardening_and_whether_a_memory_limit_can_be_held(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both are what a record will say it ran under, so a reader can check the machine before the run."""
    _verified(monkeypatch)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    rows = dict(_rows(result.stdout))
    assert rows["Filesystem hardening"] in ("posix", "windows_profile_acl")
    held = memory_limit_enforceable()
    kind = MEMORY_LIMIT_KIND if held else "none"
    state = "enforced" if held else "not enforced on this platform"
    assert rows["Evaluator memory limit"] == f"{kind} ({state})"


def test_table_report_and_exit_4_without_an_evaluator(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(health_mod, "resolve_opa", lambda override: None)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 4
    assert "ILTERO_OPA_PATH" in result.stdout


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_a_machine_that_is_not_ready_says_why_on_stderr(monkeypatch: pytest.MonkeyPatch, output_format: str) -> None:
    monkeypatch.setattr(health_mod, "resolve_opa", lambda override: None)
    monkeypatch.setattr(health_mod, "locate", lambda name: None)
    result = runner.invoke(app, ["doctor", "--format", output_format])
    assert result.exit_code == 4
    errors = [line for line in result.stderr.splitlines() if line.startswith("Error: Not ready: ")]
    assert any("ILTERO_OPA_PATH" in line for line in errors)
    assert any("git was not found" in line for line in errors)


def test_a_ready_machine_prints_nothing_on_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    _verified(monkeypatch)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0 and result.stderr == ""


def test_a_tampered_evaluator_exits_9(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(override: Path | None) -> OpaBinary | None:
        raise IntegrityError("does not match the pinned release")

    monkeypatch.setattr(health_mod, "resolve_opa", refuse)
    result = runner.invoke(app, ["doctor", "--format", "json"])
    assert result.exit_code == 9
    assert json.loads(result.stdout)["evaluator"]["problem_code"] == 9


def test_doctor_never_exits_a_verdict_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(health_mod, "resolve_opa", lambda override: None)
    monkeypatch.setattr(health_mod, "locate", lambda name: None)
    assert runner.invoke(app, ["doctor"]).exit_code == 4


def test_root_options_and_settings_feed_the_report(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _verified(monkeypatch)
    result = runner.invoke(app, ["--scratch-dir", str(tmp_path / "flag"), "doctor", "--format", "json"])
    report = json.loads(result.stdout)
    assert report["scratch_dir"] == str(tmp_path / "flag")
    assert "cache_dir" not in report


def test_doctor_is_a_report_not_a_setup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _verified(monkeypatch)
    runner.invoke(app, ["--scratch-dir", str(tmp_path / "flag"), "doctor", "--format", "json"])
    assert not (tmp_path / "flag").exists()


@pytest.mark.parametrize(
    ("problem", "code"),
    [
        (EvaluatorError("iltero-schemas has no installed metadata, so a record cannot name it"), 4),
        (IntegrityError("the installed iltero-schemas does not match its own file list: x"), 9),
    ],
    ids=["no installed metadata", "a changed package file"],
)
def test_a_contract_package_that_cannot_be_named_is_reported_and_exits_its_code(
    monkeypatch: pytest.MonkeyPatch, problem: IlteroError, code: int
) -> None:
    """The report is still printed, so the other reply are there when they are most needed."""
    _verified(monkeypatch)

    def refuse() -> None:
        raise problem

    monkeypatch.setattr(health_mod, "contract_identity", refuse)
    result = runner.invoke(app, ["doctor", "--format", "json"])
    assert result.exit_code == code
    report = json.loads(result.stdout)
    assert report["ready"] is False and report["evaluator"]["verified"] is True
    assert report["schemas"]["problem"] == problem.message and report["schemas"]["problem_code"] == code


def test_a_failure_to_find_out_about_isolation_is_a_warning_and_keeps_the_exit_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unknown() -> bool:
        raise EvaluatorError("The CLI cannot isolate the program it is about to start: too many open files.")

    _verified(monkeypatch)
    monkeypatch.setattr(health_mod, "isolation_available", unknown)
    result = runner.invoke(app, ["doctor", "--format", "json"])
    report = json.loads(result.stdout)
    assert result.exit_code == 0 and report["program_isolation"] is False
    assert any("cannot isolate" in warning for warning in report["warnings"])
