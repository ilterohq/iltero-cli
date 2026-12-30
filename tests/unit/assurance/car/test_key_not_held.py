"""A signing key that the signing keys file does not list: what still refuses, and what is said.

The record is never verified, and nothing says a check of it failed. Every command that reads only the problems of a
record still refuses it.
"""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.kept_bundles import KEY_NOT_IN_THE_TRUST_SET
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID, vector_signing_keys
from iltero_schemas.vectors.vector_trust_sets import KEPT_BUNDLE_TRUST_SETS, vector_trust_sets

from iltero import cli
from iltero.assurance.bundle.signing_keys import SIGNING_KEYS_FILE_SETTING
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.render import render_json, render_text
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.display import in_sentence, trust_reason
from iltero.assurance.car.report.html import render_html
from iltero.assurance.car.report.location import UnitLocation
from iltero.assurance.car.report.markdown import render_markdown
from iltero.assurance.car.report.sarif import NOT_DECIDED, render_sarif
from iltero.assurance.car.report.summary import render_summary
from iltero.assurance.car.verified import VerifyReport, verify_record
from iltero.assurance.car.vulnerability_notes import NO_NOTES
from iltero.assurance.car.written_record_check import check_written_record
from iltero.assurance.run.after_the_change import REVOKED_EARLIER_KEY
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.prior import read_prior
from iltero.core.exceptions import EvaluatorError, IntegrityError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.assurance.car.conftest import sample_record_folder

SERVED = "iac/tracked_run_deployed.json"
RUNTIME = "iac/tracked_run_runtime_check.json"
LOCAL = "iac/local_run.json"
# Words that would say a check found something wrong.
FOUND_WRONG = ("does not hold", "does not verify", "differs", "FAILED", "Verification failed")


def _statement(name: str) -> bytes:
    return (Path(str(VECTORS)) / "run_statements" / name).read_bytes()


def _no_key_listed(monkeypatch: pytest.MonkeyPatch) -> None:
    trust_keys(monkeypatch, {})


def _verified(path: Path, statement: bytes | None = None) -> VerifyReport:
    return verify_record(
        load_record(path), signing_keys_source(), statement, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )


def _claims(report: VerifyReport) -> dict[str, str]:
    return {claim.key: claim.value for claim in report.claims}


def _without_evaluation_files(path: Path) -> None:
    for folder in path.parent.rglob("evaluations"):
        shutil.rmtree(folder)


def _change_a_module(path: Path) -> None:
    module = next(path.parent.rglob("*.rego"))
    module.write_bytes(module.read_bytes() + b"\n")


def _in_the_layout(tmp_path: Path, name: str) -> OutLayout:
    """The sample record ``name``, laid out as the unit's record under ``--out``."""
    layout = OutLayout(tmp_path / "out", "root")
    shutil.copytree(sample_record_folder(name, tmp_path / "sample").parent, layout.car_file.parent)
    return layout


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str]:
    monkeypatch.setattr("sys.argv", ["iltero", *args])
    code = cli._run()
    captured = capsys.readouterr()
    return code, " ".join((captured.out + captured.err).split())


def test_a_key_not_listed_alone_leaves_the_record_undecided(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_key_listed(monkeypatch)
    report = _verified(sample_record_folder(SERVED, tmp_path))
    assert KEY_NOT_IN_THE_TRUST_SET in [problem.message for problem in report.problems]
    assert report.not_decided and report.only_unchecked and report.exit_code is ExitCode.INTEGRITY_FAILED
    assert _claims(report)["record_integrity"] == (
        "NOT DECIDED — the signature of an assertion bundle the server sent was not "
        "checked. No other problem was found. The checks that require "
        "the signature were not made."
    )
    assert _claims(report)["verdict"].endswith(
        "The signature of an assertion bundle the server sent was not checked, so this is not verified."
    )


def test_a_key_not_listed_and_a_changed_module_fail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_key_listed(monkeypatch)
    path = sample_record_folder(SERVED, tmp_path)
    _change_a_module(path)
    report = _verified(path)
    assert not report.not_decided and not report.only_unchecked
    assert _claims(report)["record_integrity"].startswith("FAILED")


def test_a_key_not_listed_and_a_missing_runtime_file_leave_the_record_undecided_and_name_both(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_key_listed(monkeypatch)
    path = sample_record_folder(RUNTIME, tmp_path)
    _without_evaluation_files(path)
    report = _verified(path)
    assert report.not_decided and report.only_unchecked and report.files_not_given
    said = _claims(report)["record_integrity"]
    assert "the signature of an assertion bundle the server sent was not checked" in said and "not given" in said
    assert "names key" in report.integrity_detail and "The first file not given" in report.integrity_detail


def test_a_key_not_listed_and_another_failed_check_fail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_key_listed(monkeypatch)
    path = sample_record_folder(SERVED, tmp_path)
    next(path.parent.rglob("events.json")).write_bytes(b"{}")
    report = _verified(path)
    assert not report.not_decided and report.exit_code is ExitCode.INTEGRITY_FAILED


def test_a_revoked_key_fails_the_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    trust_keys(monkeypatch, vector_trust_sets(KEPT_BUNDLE_TRUST_SETS)["development_key_revoked"])
    report = _verified(sample_record_folder(SERVED, tmp_path))
    assert report.problems and not report.not_decided and not report.only_unchecked


def test_a_record_that_fails_for_a_revoked_key_shows_the_contract_s_detail_in_text_and_in_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_keys(monkeypatch, vector_trust_sets(KEPT_BUNDLE_TRUST_SETS)["development_key_revoked"])
    record = load_record(sample_record_folder(SERVED, tmp_path))
    report = _verified(record.source)
    detail = report.integrity_detail
    assert "names a signing key that was revoked, so its signature was not checked." in detail
    render_text(report, NO_NOTES)
    assert detail in " ".join(capsys.readouterr().out.split())
    assert "was revoked, so its signature was not checked" in render_markdown(
        build_report(record, report, list_names=True)
    )


def test_a_later_stage_refuses_a_record_whose_key_is_not_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_key_listed(monkeypatch)
    layout = _in_the_layout(tmp_path, SERVED)
    with pytest.raises(IntegrityError, match="could not verify the record") as refused:
        read_prior(layout, Stage.POST_VERIFY, IAC_CHANGE, signing_keys_source())
    cause, closing = refused.value.next_steps
    assert (
        cause.startswith("The signature of an assertion bundle the server sent was not checked")
        and closing == "Nothing was added to it."
    )
    assert cause.endswith("Ask the server's operator for the current signing keys file.")


def test_record_scope_refuses_a_record_whose_key_is_not_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _no_key_listed(monkeypatch)
    path = sample_record_folder(SERVED, tmp_path)
    code, said = _run(monkeypatch, capsys, "record", "scope", str(path), "--stage", "plan")
    assert code == ExitCode.INTEGRITY_FAILED
    assert (
        "could not be verified. The signature of an assertion bundle the server sent was not checked"
        in said.replace("Error: ", "")
    )


@requires_opa
def test_replay_refuses_a_record_whose_key_is_not_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    _no_key_listed(monkeypatch)
    path = sample_record_folder(SERVED, tmp_path)
    code, said = _run(monkeypatch, capsys, "record", "replay", str(path))
    assert (
        code == ExitCode.INTEGRITY_FAILED
        and "The signature of an assertion bundle the server sent was not checked" in said
    )


def test_a_stage_writes_no_record_whose_key_is_not_listed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_key_listed(monkeypatch)
    path = sample_record_folder(SERVED, tmp_path)
    document = json.loads(path.read_bytes())
    path.write_bytes(canonical_bytes(document))
    with pytest.raises(EvaluatorError, match="does not list key dev-signing-key-vectors"):
        check_written_record(document, out_dir=path.parent, car_file=path, signing_keys_source=signing_keys_source())


Arrange = Callable[[pytest.MonkeyPatch], None]


def _no_file(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SIGNING_KEYS_FILE_SETTING, raising=False)


def _another_file(monkeypatch: pytest.MonkeyPatch) -> None:
    keys = {key_id: key for key_id, key in vector_signing_keys().items() if key_id != SERVER_KEY_ID}
    trust_keys(monkeypatch, keys)


@pytest.mark.parametrize("name", [SERVED, LOCAL], ids=["with a served bundle", "without a served bundle"])
@pytest.mark.parametrize(
    ("arrange", "why"),
    [(_no_file, "no signing keys file was given"), (_another_file, "does not list key")],
    ids=["no file", "another file"],
)
def test_a_statement_whose_key_is_not_listed_is_said_to_be_unchecked(
    name: str, arrange: Arrange, why: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    arrange(monkeypatch)
    report = _verified(sample_record_folder(name, tmp_path), _statement("iac/tracked_run_deployed.json"))
    said = report.statement_not_checked
    assert said is not None and why in said and "signature was not checked" in said
    assert "may not be the server's" in said
    level = report.verification.trust_level
    assert level.reason == "run_statement_key_not_held"
    assert report.statement_refusal == said
    assert report.trust_reason_text() == trust_reason(level.level, level.reason)
    assert "or the statement may be forged" in report.trust_reason_text()
    assert report.exit_code is ExitCode.INTEGRITY_FAILED and report.only_unchecked
    claims = _claims(report)
    assert claims["run_statement"] == f"NOT CHECKED — {in_sentence(said)}"
    assert claims["signed_by"] == "NONE — the run statement's signature was not checked"
    assert not [word for word in FOUND_WRONG if word in " ".join(claims.values())]


def test_a_statement_that_is_not_the_record_s_is_still_said_not_to_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, vector_reader_signing_keys_file(run_statement_vector_keys()).keys)
    report = _verified(sample_record_folder(SERVED, tmp_path), _statement("iac/tracked_run.json"))
    assert report.statement_not_checked is None and not report.only_unchecked
    assert _claims(report)["run_statement"].startswith("DOES NOT HOLD")


@pytest.mark.parametrize("name", [SERVED, LOCAL], ids=["with a served bundle", "without a served bundle"])
def test_every_format_marks_an_unchecked_record_as_unchecked_and_never_as_failed(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _no_file(monkeypatch)
    record = load_record(sample_record_folder(name, tmp_path))
    report = _verified(record.source, _statement("iac/tracked_run_deployed.json"))

    render_text(report, NO_NOTES)
    text = capsys.readouterr()
    first = text.out.splitlines()[0]
    assert "not checked" in " ".join(text.out.split()) and "none given" in text.out
    assert not [word for word in FOUND_WRONG if word in first]

    assert "Error:" not in text.err
    render_json(report)
    shown = capsys.readouterr()
    assert json.loads(shown.out)["signing_keys_file"] is None
    assert "signature was not checked" in " ".join(shown.err.split())

    built = build_report(record, report, list_names=False)
    assert built.undecided and built.failed_because
    markdown, page, summary = render_markdown(built), render_html(built), render_summary(built, record)
    assert summary.startswith("## ? ")
    assert "## ✗" not in markdown and 'class="failed"' not in page
    for output in (markdown, page, summary):
        assert "was not checked" in output
        assert "does not hold" not in output
    # A record with no served bundle holds by itself, and only its run statement was not checked. It is marked the
    # same way.
    assert not built.verified and built.title.startswith("UNVERIFIED: ")
    assert "## ? " in markdown and 'class="unchecked"' in page
    for output in (markdown, page):
        match = output.split("Does the evidence match?")[1]
        assert "Not decided." in match and "Yes. The record agrees" not in match
        assert "Verification could not be decided" in output.split("What remains uncertain?")[-1]
    with pytest.raises(IntegrityError) as refused:
        render_sarif(built, record.car, None, {})  # type: ignore[arg-type]
    assert str(refused.value) == NOT_DECIDED


def test_a_report_of_a_record_another_run_s_statement_refuses_is_marked_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, vector_reader_signing_keys_file(run_statement_vector_keys()).keys)
    record = load_record(sample_record_folder(SERVED, tmp_path))
    built = build_report(record, _verified(record.source, _statement("iac/tracked_run.json")), list_names=False)
    assert not built.verified and not built.undecided and built.title.startswith("UNVERIFIED: ")
    markdown = render_markdown(built)
    assert "## ✗ " in markdown
    assert "No. " in markdown.split("Does the evidence match?")[1].splitlines()[2]
    assert "Verification failed" in markdown.split("What remains uncertain?")[-1]
    with pytest.raises(IntegrityError, match="failed verification"):
        render_sarif(built, record.car, None, {})  # type: ignore[arg-type]


def test_the_reports_name_the_signing_keys_file_and_the_time_of_the_check(tmp_path: Path) -> None:
    record = load_record(sample_record_folder(LOCAL, tmp_path))
    report = _verified(record.source)
    markdown = render_markdown(build_report(record, report, list_names=False))
    assert "**Signing keys file:** none given" in markdown and "**Verified at:**" in markdown


def test_a_refusal_for_a_revoked_key_says_how_many_other_problems_the_record_has(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, vector_trust_sets(KEPT_BUNDLE_TRUST_SETS)["development_key_revoked"])
    layout = _in_the_layout(tmp_path, SERVED)
    _change_a_module(layout.car_file)
    with pytest.raises(IntegrityError, match="lists as revoked") as refused:
        read_prior(layout, Stage.POST_VERIFY, IAC_CHANGE, signing_keys_source())
    count, closing = refused.value.next_steps
    assert re.fullmatch(r"The record also has \d+ other problems?\.", count), count
    assert closing == REVOKED_EARLIER_KEY


def test_the_short_outputs_name_the_revoked_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_keys(monkeypatch, vector_trust_sets(KEPT_BUNDLE_TRUST_SETS)["development_key_revoked"])
    record = load_record(sample_record_folder(SERVED, tmp_path))
    report = _verified(record.source)
    said = (
        "The signing keys file given lists key dev-signing-key-vectors, which an assertion bundle names as its signer, "
        "as revoked."
    )
    assert _claims(report)["signed_by"].endswith(said)
    built = build_report(record, report, list_names=False)
    assert said in render_summary(built, record).splitlines()[0].replace("\\", "")
    with pytest.raises(IntegrityError) as refused:
        render_sarif(built, record.car, None, {})  # type: ignore[arg-type]
    assert str(refused.value).endswith(said)


@pytest.mark.parametrize("options", [["--summary"], ["--format", "sarif"]], ids=["summary", "sarif"])
def test_a_summary_and_a_sarif_file_say_the_notes_beside_them(
    options: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_keys(monkeypatch, vector_reader_signing_keys_file(run_statement_vector_keys()).keys)
    record = sample_record_folder(SERVED, tmp_path)
    statement = tmp_path / "statement.json"
    statement.write_bytes(_statement("iac/tracked_run_deployed.json"))
    monkeypatch.setattr(
        "sys.argv", ["iltero", "record", "report", str(record), "--statement", str(statement), *options]
    )
    monkeypatch.setattr(
        "iltero.commands.record.unit_location",
        lambda config, car: UnitLocation("network", "infra/network", Path("infra/network"), Path(".")),
    )
    monkeypatch.setattr("iltero.commands.record.loaded_config", lambda path: None)
    code = cli._run()
    shown = capsys.readouterr()
    assert code == ExitCode.OK, shown.err
    assert "Warning: The signing keys file given has no expiry date." in " ".join(shown.err.split())
    if "sarif" in options:
        properties = json.loads(shown.out)["runs"][0]["properties"]
        assert properties["trust_level"] == "policy_enforced" and properties["trust_level_reason"]
        assert properties["signing_keys_file_digest"].startswith("sha256:")
