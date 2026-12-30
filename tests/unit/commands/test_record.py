"""``iltero record build``, ``verify`` and ``report`` from the command line."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys

from iltero import cli
from iltero.assurance.bundle import signing_keys
from iltero.assurance.car import verified
from iltero.assurance.car.record_package import CAR_FILE, MANIFEST_FILE
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project
from tests.signing_keys_helper import trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder
from tests.unit.cloud.signing import signing_keys_bytes, write_signing_keys

Run = Callable[..., tuple[int, str]]


_REAL_READER = signing_keys.read_given_file


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


def test_build_without_partial_names_the_stages_that_have_not_run(recorded: Path, run: Run) -> None:
    code, output = run("record", "build", "--out", str(recorded))
    assert code == ExitCode.USAGE_ERROR
    assert "post_deploy" in output and "pre_deploy" not in output and "--allow-missing-stages" in output
    assert not list(recorded.rglob("car-*"))


def test_build_partial_writes_a_bundle_that_verifies(recorded: Path, run: Run) -> None:
    code, output = run("record", "build", "--out", str(recorded), "--allow-missing-stages")
    assert code == ExitCode.OK, output
    (bundle,) = list((recorded / "units" / "root").glob("car-*"))
    assert (bundle / CAR_FILE).exists() and (bundle / MANIFEST_FILE).exists()
    code, output = run("record", "verify", str(bundle))
    assert code == ExitCode.OK, output
    # The claims table may wrap a long cell, so the sentence is looked for with its line breaks and padding removed.
    assert "NONE — no run statement was given, or its signature did not verify" in " ".join(output.split())


def test_build_counts_every_file_it_wrote_including_the_manifest(recorded: Path, run: Run) -> None:
    code, output = run("record", "build", "--out", str(recorded), "--allow-missing-stages")
    assert code == ExitCode.OK, output
    (bundle,) = list((recorded / "units" / "root").glob("car-*"))
    written = sum(1 for path in bundle.rglob("*") if path.is_file())
    assert f"Wrote {written} files to " in output and "including MANIFEST.json" in output


def test_verify_reports_a_tampered_bundle_and_exits_nine(recorded: Path, run: Run) -> None:
    run("record", "build", "--out", str(recorded), "--allow-missing-stages")
    (bundle,) = list((recorded / "units" / "root").glob("car-*"))
    artifact = next((bundle / "artifacts").iterdir())
    artifact.write_bytes(artifact.read_bytes() + b" ")
    code, output = run("record", "verify", str(bundle))
    assert code == ExitCode.INTEGRITY_FAILED
    assert "FAILED" in output and "Nothing the record says is established" in output
    assert "NOT ESTABLISHED" in output  # the record's own words about itself are not repeated


def test_verify_as_json_prints_the_verification_report(recorded: Path, run: Run) -> None:
    code, output = run("record", "verify", str(recorded / "units" / "root"), "--format", "json")
    assert code == ExitCode.OK
    report = VerificationReport.model_validate(json.loads(output))
    record = (recorded / "units" / "root" / CAR_FILE).read_bytes()
    assert report.record.digest == digest(record)
    states = {name: result.state for name, result in report.properties}
    assert "verified" not in states.values()
    assert states["integrity"] == "claimed_by_record" and report.properties.integrity.reason == "file_digests"
    assert (states["plan_apply_match"], states["deployment_coverage"]) == ("not_performed", "not_assessed")


def test_verify_as_json_of_a_tampered_record_prints_only_the_report_on_stdout(
    recorded: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = recorded / "units" / "root"
    artifact = next((unit / "artifacts").iterdir())
    artifact.write_bytes(artifact.read_bytes() + b" ")
    monkeypatch.setattr(sys, "argv", ["iltero", "record", "verify", str(unit), "--format", "json"])
    assert cli._run() == ExitCode.INTEGRITY_FAILED
    captured = capsys.readouterr()
    report = VerificationReport.model_validate(json.loads(captured.out))
    assert report.properties.integrity.state == "failed"
    assert "does not match the digest the record gives it" in captured.err


def test_verify_as_text_says_what_a_record_never_claims(recorded: Path, run: Run) -> None:
    code, output = run("record", "verify", str(recorded / "units" / "root"))
    assert code == ExitCode.OK
    assert "Self-attested" in output and "NOT ASSESSED" in output
    assert "External review" not in output and "Attester identity" not in output
    assert "policy-enforced" not in output.lower()
    assert "Policy-enforced" not in output


def test_build_for_a_unit_with_no_record_is_an_input_error(recorded: Path, run: Run) -> None:
    code, output = run("record", "build", "--out", str(recorded), "--unit", "network", "--allow-missing-stages")
    assert code == ExitCode.INVALID_INPUT and "There is no record for unit" in output


def test_verify_of_something_that_is_not_a_record_is_an_input_error(tmp_path: Path, run: Run) -> None:
    (tmp_path / "car.json").write_text(
        '{"apiVersion": "iltero.com/v1", "kind": "ChangeAssuranceRecord"}', encoding="utf-8"
    )
    code, output = run("record", "verify", str(tmp_path))
    assert code == ExitCode.INVALID_INPUT and "This version of the CLI cannot read this record" in output


@pytest.mark.parametrize("command", [("record", "build"), ("iac", "check")])
def test_unit_default_is_printed_once(command: tuple[str, ...], run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    """Typer prints ``[default: root]`` itself; no help text may repeat it."""
    monkeypatch.setenv("COLUMNS", "200")
    code, output = run(*command, "--help")
    assert code == ExitCode.OK
    assert output.count("root") == 1, output


def test_report_prints_markdown_by_default_and_exits_with_the_verification(recorded: Path, run: Run) -> None:
    code, output = run("record", "report", str(recorded / "units" / "root"))
    assert code == ExitCode.OK, output
    assert (
        output.startswith("# Change Assurance Record")
        and "Evidence integrity is not deployment authorization" in output
    )


def test_report_with_exit_with_record_writes_the_report_then_exits_with_the_records_code(
    recorded: Path, run: Run, tmp_path: Path
) -> None:
    # The recorded run had no evaluator, so its plan stage exited with the coverage gap code.
    target = str(recorded / "units" / "root")
    code, output = run("record", "report", target, "--exit-with-record", "--out", str(tmp_path / "r"))
    assert code == ExitCode.COVERAGE_GAP, output
    assert (tmp_path / "r" / "record-report.md").exists()


def test_report_with_exit_with_record_still_exits_9_for_a_record_that_does_not_verify(recorded: Path, run: Run) -> None:
    events = recorded / "units" / "root" / "plan" / "events.json"
    events.write_bytes(events.read_bytes().replace(b"evaluator_unavailable", b"evaluator_crash"))
    code, _ = run("record", "report", str(recorded / "units" / "root"), "--exit-with-record")
    assert code == ExitCode.INTEGRITY_FAILED


def test_report_as_html_is_written_under_out(recorded: Path, run: Run, tmp_path: Path) -> None:
    code, output = run(
        "record", "report", str(recorded / "units" / "root"), "--format", "html", "--out", str(tmp_path / "r")
    )
    assert code == ExitCode.OK, output
    page = (tmp_path / "r" / "record-report.html").read_text(encoding="utf-8")
    assert page.startswith("<!doctype html>") and "What remains uncertain?" in page


def test_report_of_a_record_that_does_not_verify_exits_as_verify_does(recorded: Path, run: Run) -> None:
    events = recorded / "units" / "root" / "plan" / "events.json"
    events.write_bytes(events.read_bytes().replace(b"evaluator_unavailable", b"evaluator_crash"))
    code, output = run("record", "report", str(recorded / "units" / "root"))
    assert code == ExitCode.INTEGRITY_FAILED
    assert "verification FAILED" in output


def test_report_as_sarif_is_written_under_out_from_inside_the_project(
    recorded: Path, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "project"))
    code, output = run(
        "record", "report", str(recorded / "units" / "root"), "--format", "sarif", "--out", str(tmp_path / "r")
    )
    assert code == ExitCode.OK, output
    # The second run says that the pre-deploy stage needs the server.
    (sarif_run, _) = json.loads((tmp_path / "r" / "record-report.sarif").read_text(encoding="utf-8"))["runs"]
    (where,) = sarif_run["results"][0]["locations"]
    assert where["physicalLocation"]["artifactLocation"]["uri"] == "."


def test_report_as_sarif_outside_a_project_is_a_usage_error(
    recorded: Path, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(tmp_path / "elsewhere")
    code, output = run("record", "report", str(recorded / "units" / "root"), "--format", "sarif")
    assert code == ExitCode.USAGE_ERROR and "inside the project" in output and "--config" in output


def test_report_as_sarif_finds_the_project_from_the_configuration_named_with_config(
    recorded: Path, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = git_project(tmp_path / "project")
    (tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(tmp_path / "elsewhere")
    config = str(project / ".iltero" / "config.yml")
    code, output = run("record", "report", str(recorded / "units" / "root"), "--format", "sarif", "--config", config)
    assert code == ExitCode.OK, output
    (sarif_run, _) = json.loads(output[output.index("{") :])["runs"]
    assert sarif_run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "."


def test_report_as_sarif_of_a_record_that_does_not_verify_writes_nothing(
    recorded: Path, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "project"))
    events = recorded / "units" / "root" / "plan" / "events.json"
    events.write_bytes(events.read_bytes().replace(b"evaluator_unavailable", b"evaluator_crash"))
    code, output = run(
        "record", "report", str(recorded / "units" / "root"), "--format", "sarif", "--out", str(tmp_path / "r")
    )
    assert code == ExitCode.INTEGRITY_FAILED and "writes no SARIF report" in output
    assert not (tmp_path / "r" / "record-report.sarif").exists()


@pytest.fixture
def tracked_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The contract's sample record of a tracked run, with every file it kept, checked with the sample keys."""
    trust_keys(monkeypatch, vector_signing_keys())
    return sample_record_folder("iac/tracked_run_deployed.json", tmp_path / "folder")


def _keys_file(tmp_path: Path) -> Path:
    return write_signing_keys(tmp_path / "keys", signing_keys_bytes())


def test_verify_checks_a_tracked_record_with_the_signing_keys_file_given(
    tracked_record: Path, tmp_path: Path, run: Run
) -> None:
    code, output = run("record", "verify", str(tracked_record), "--signing-keys-file", str(_keys_file(tmp_path)))
    assert code == ExitCode.OK, output


@pytest.mark.parametrize(("name", "said"), [("missing.json", "cannot open"), (".", "not a regular file")])
def test_a_signing_keys_file_option_naming_no_file_is_an_invalid_input_as_the_setting_is(
    name: str, said: str, tracked_record: Path, tmp_path: Path, run: Run
) -> None:
    code, output = run("record", "verify", str(tracked_record), "--signing-keys-file", str(tmp_path / name))
    assert code == ExitCode.INVALID_INPUT and said in output, output


def test_a_signing_keys_file_the_contract_refuses_is_an_invalid_input(
    tracked_record: Path, tmp_path: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(signing_keys, "read_given_file", _REAL_READER)
    path = write_signing_keys(tmp_path / "keys", b"not json")
    code, output = run("record", "verify", str(tracked_record), "--signing-keys-file", str(path))
    assert code == ExitCode.INVALID_INPUT and "not a signing keys file this CLI accepts" in output, output


def test_the_option_wins_over_the_setting(
    tracked_record: Path, tmp_path: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", str(tmp_path / "missing.json"))
    code, output = run("record", "verify", str(tracked_record), "--signing-keys-file", str(_keys_file(tmp_path)))
    assert code == ExitCode.OK, output


def test_a_setting_naming_no_file_is_an_invalid_input_once_a_tracked_record_needs_it(
    tracked_record: Path, tmp_path: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", str(tmp_path / "missing.json"))
    code, output = run("record", "verify", str(tracked_record))
    assert code == ExitCode.INVALID_INPUT and "cannot open" in output, output


@pytest.mark.parametrize("command", [("verify",), ("replay",), ("report",), ("scope", "--stage", "plan")])
def test_a_command_reads_the_signing_keys_file_it_was_given_also_for_a_local_record(
    command: tuple[str, ...], recorded: Path, tmp_path: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A command that reads a record reads the file whenever one was given, so one that cannot be read stops it."""
    monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", str(tmp_path / "missing.json"))
    code, output = run("record", command[0], str(recorded / "units" / "root"), *command[1:])
    assert code == ExitCode.INVALID_INPUT and "cannot open" in output, output


def test_verify_of_a_local_record_needs_no_signing_keys_file(recorded: Path, run: Run) -> None:
    code, output = run("record", "verify", str(recorded / "units" / "root"))
    assert code == ExitCode.OK, output
    assert "Signing keys file: none given" in " ".join(output.split())


@pytest.mark.parametrize(
    "command",
    [
        ("record", "verify"),
        ("record", "report"),
        ("record", "replay"),
        ("record", "scope"),
        ("audit", "package"),
    ],
)
def test_the_signing_keys_file_option_is_listed_in_help(command: tuple[str, ...], run: Run) -> None:
    code, output = run(*command, "--help")
    assert code == ExitCode.OK, output
    assert "--signing-keys-file" in output


@pytest.fixture
def report_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, object]]:
    """The keywords every call of the contract's report is given, with the call still made."""
    calls: list[dict[str, object]] = []
    real = verified.verification_report

    def spy(*args: object, **kwargs: object) -> object:
        calls.append(kwargs)
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(verified, "verification_report", spy)
    return calls


def _compared_with_nothing(call: dict[str, object]) -> bool:
    return (
        call["every_accepted_record_required"] is False
        and call["other_records"] == ()
        and call["records_given_with_a_wrong_file"] == ()
        and call["records_not_read"] == ()
    )


def test_record_verify_does_not_require_every_accepted_record_of_its_unit(
    recorded: Path, run: Run, report_calls: list[dict[str, object]]
) -> None:
    code, _ = run("record", "verify", str(recorded / "units" / "root"))
    assert code == ExitCode.OK
    assert report_calls
    assert all(_compared_with_nothing(call) for call in report_calls)


def test_record_report_does_not_require_every_accepted_record_of_its_unit(
    recorded: Path, run: Run, report_calls: list[dict[str, object]]
) -> None:
    code, _ = run("record", "report", str(recorded / "units" / "root"))
    assert code == ExitCode.OK
    assert report_calls
    assert all(_compared_with_nothing(call) for call in report_calls)
