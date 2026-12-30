"""``record verify`` and ``record report`` with the run statement the server signed when the record's run ended."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.display import DISPLAY_WORDS, render
from iltero_schemas.models.common.report_trust import PartNotCompared, ReportedReplacement, StatementTrustRoot
from iltero_schemas.statement import MAX_RUN_STATEMENT_BYTES, RUN_STATEMENT_FILE_NAME
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero import cli
from iltero.assurance.bundle import signing_keys
from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car import claims as claims_module
from iltero.assurance.car.claims import SIGNED_HOLDS
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.record_package import read_record, record_package_name, write_record_package
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.render import VERIFY_SIGNED, VERIFY_SIGNED_NO_MANIFEST, VERIFY_STATEMENT_FAILED, render_text
from iltero.assurance.car.report.collect import SIGNED, build_report
from iltero.assurance.car.report.display import signed_by
from iltero.assurance.car.report.evidence import MATCHES_SIGNED
from iltero.assurance.car.run_statement_file import statement_bytes
from iltero.assurance.car.run_statement_line import statement_line
from iltero.assurance.car.verified import NO_STATEMENT_FOUND, STATEMENT_FAILED, verify_record
from iltero.assurance.car.vulnerability_notes import NO_NOTES
from iltero.core.exceptions import EvaluatorError, InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

_REAL_READER = signing_keys.read_given_file
RECORD = "iac/tracked_run_deployed.json"
# The server the vector signing keys file is for.
SERVER = "development"
OTHER = "iac/tracked_run_post_verify.json"


def _statement(name: str) -> bytes:
    return (Path(str(VECTORS)) / "run_statements" / name).read_bytes()


@pytest.fixture(autouse=True)
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every check trusts the development keys, the run statement key among them, as a reader of the vectors does."""
    trust_keys(monkeypatch, run_statement_vector_keys())


def test_a_statement_that_lists_the_record_raises_its_trust_level(tmp_path: Path) -> None:
    report = verify_record(
        load_record(sample_record_folder(RECORD, tmp_path)),
        signing_keys_source(),
        _statement(RECORD),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    level = report.verification.trust_level
    assert (level.level, level.reason) == ("policy_enforced", "run_statement")
    assert report.exit_code is ExitCode.OK
    claims = {claim.key: claim.value for claim in report.claims}
    root = report.verification.trust_root
    assert root is not None
    file = signing_keys_source().required_file()
    assert claims["signed_by"] == signed_by(root.key_id, file).rstrip(".")
    values = {
        "key_id": root.key_id,
        "server": file.server,
        "operator": file.operator,
        "issued_at": file.issued_at,
        "given_signing_keys_file_digest": file.file_digest,
    }
    assert claims["signed_by"] == render(DISPLAY_WORDS.signed_by, values).rstrip(".")


def test_a_statement_of_another_run_fails_verification(tmp_path: Path) -> None:
    report = verify_record(
        load_record(sample_record_folder(RECORD, tmp_path)),
        signing_keys_source(),
        _statement(OTHER),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert report.verification.trust_level.level == "self_attested"
    assert report.exit_code is ExitCode.INTEGRITY_FAILED


def test_bytes_that_are_not_a_run_statement_are_an_invalid_input(tmp_path: Path) -> None:
    record = load_record(sample_record_folder(RECORD, tmp_path))
    with pytest.raises(InvalidInputError, match="is not a run statement"):
        verify_record(
            record, signing_keys_source(), b"not a statement", cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        )


def test_a_tracked_record_read_with_no_statement_says_so_and_stays_self_attested(tmp_path: Path) -> None:
    report = verify_record(
        load_record(sample_record_folder(RECORD, tmp_path)),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    level = report.verification.trust_level
    assert (level.level, level.reason) == ("self_attested", "no_statement_given")
    assert NO_STATEMENT_FOUND in report.notes and report.exit_code is ExitCode.OK


def test_a_record_that_does_not_hold_together_is_never_trusted_whatever_its_statement_says(tmp_path: Path) -> None:
    """The CLI's own checks come first: a statement cannot vouch for a record whose files do not match it."""
    path = sample_record_folder(RECORD, tmp_path)
    cited = next(path.parent.rglob("events.json"))
    cited.write_bytes(cited.read_bytes() + b" ")
    report = verify_record(
        load_record(path),
        signing_keys_source(),
        _statement(RECORD),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    level = report.verification.trust_level
    assert (level.level, level.reason) == ("self_attested", "integrity_failed")
    assert report.exit_code is ExitCode.INTEGRITY_FAILED


def _verify(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    monkeypatch.setattr(sys, "argv", ["iltero", "record", "verify", *argv])
    code = cli._run()
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def _package(tmp_path: Path) -> Path:
    path = sample_record_folder(RECORD, tmp_path / "folder")
    car, _ = read_record(path)
    return write_record_package(
        car, source_root=path.parent, dest=tmp_path / "out" / record_package_name(car)
    ).directory


def test_verify_picks_up_the_statement_kept_beside_a_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = _package(tmp_path)
    (package.parent / RUN_STATEMENT_FILE_NAME).write_bytes(_statement(RECORD))
    code, output = _verify(monkeypatch, capsys, str(package))
    assert code == ExitCode.OK and "Policy-enforced" in output, output


def test_verify_never_reads_a_statement_inside_a_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = _package(tmp_path)
    (package / RUN_STATEMENT_FILE_NAME).write_bytes(_statement(RECORD))
    code, output = _verify(monkeypatch, capsys, str(package))
    assert "Policy-enforced" not in output and NO_STATEMENT_FOUND in output, output


def test_verify_never_picks_up_a_statement_beside_a_unit_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = sample_record_folder(RECORD, tmp_path / "folder")
    (path.parent.parent / RUN_STATEMENT_FILE_NAME).write_bytes(_statement(RECORD))
    code, output = _verify(monkeypatch, capsys, str(path.parent))
    assert "Policy-enforced" not in output, output


def test_a_statement_beside_a_package_that_does_not_hold_fails_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = _package(tmp_path)
    (package.parent / RUN_STATEMENT_FILE_NAME).write_bytes(_statement(OTHER))
    code, _ = _verify(monkeypatch, capsys, str(package))
    assert code == ExitCode.INTEGRITY_FAILED


def test_a_statement_option_naming_no_file_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = sample_record_folder(RECORD, tmp_path)
    code, _ = _verify(monkeypatch, capsys, str(path), "--statement", str(tmp_path / "missing.json"))
    assert code == ExitCode.USAGE_ERROR


def test_the_report_takes_the_statement_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = sample_record_folder(RECORD, tmp_path)
    statement = tmp_path / "statement.json"
    statement.write_bytes(_statement(OTHER))
    monkeypatch.setattr(sys, "argv", ["iltero", "record", "report", str(path), "--statement", str(statement)])
    assert cli._run() == ExitCode.INTEGRITY_FAILED, capsys.readouterr()


def test_a_statement_that_is_a_link_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "statement.json"
    target.write_bytes(_statement(RECORD))
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(InvalidInputError, match="is a link"):
        statement_bytes(link)


def test_a_statement_larger_than_the_contract_allows_is_refused(tmp_path: Path) -> None:
    large = tmp_path / "statement.json"
    large.write_bytes(b" " * (MAX_RUN_STATEMENT_BYTES + 1))
    with pytest.raises(InvalidInputError, match=f"larger than {MAX_RUN_STATEMENT_BYTES} bytes"):
        statement_bytes(large)


def test_a_signing_keys_file_the_contract_refuses_is_an_invalid_input(tmp_path: Path) -> None:
    path = tmp_path / "keys.json"
    path.write_bytes(b"{}")
    path.chmod(0o600)
    record = load_record(sample_record_folder(RECORD, tmp_path / "record"))
    source = SigningKeysSource(path, option_offered=True)
    with pytest.raises(InvalidInputError, match="not a signing keys file this CLI accepts"):
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(signing_keys, "read_given_file", _REAL_READER)
            verify_record(record, source, _statement(RECORD), cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE)


def test_a_package_whose_paths_do_not_make_its_record_is_one_problem_with_a_statement(tmp_path: Path) -> None:
    """The statement cannot be compared with a record the package cannot give back; that is one problem, not two."""
    package = _package(tmp_path)
    manifest = json.loads((package / "MANIFEST.json").read_bytes())
    del manifest["unpackaged_paths"][sorted(manifest["unpackaged_paths"])[0]]
    (package / "MANIFEST.json").write_bytes(canonical_bytes(manifest))
    report = verify_record(
        load_record(package),
        signing_keys_source(),
        _statement(RECORD),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert [problem.where for problem in report.problems] == ["MANIFEST.json.unpackaged_paths"]
    assert report.exit_code is ExitCode.INTEGRITY_FAILED


def test_the_text_and_the_report_say_when_a_run_statement_lists_the_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record = load_record(sample_record_folder(RECORD, tmp_path))
    report = verify_record(
        record, signing_keys_source(), _statement(RECORD), cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    render_text(report, NO_NOTES)
    assert capsys.readouterr().out.splitlines()[0] == VERIFY_SIGNED_NO_MANIFEST.format(server=SERVER)
    claims = {claim.key: claim.value for claim in report.claims}
    assert claims["record_integrity"] == SIGNED_HOLDS.format(server=SERVER)
    built = build_report(record, report, list_names=False)
    assert SIGNED.format(server=SERVER) in built.notice
    assert MATCHES_SIGNED.format(server=SERVER) in _paragraphs(built)


def test_the_text_and_the_report_say_when_a_run_statement_fails_the_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record = load_record(sample_record_folder(RECORD, tmp_path))
    report = verify_record(
        record, signing_keys_source(), _statement(OTHER), cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    render_text(report, NO_NOTES)
    assert capsys.readouterr().out.splitlines()[0] == VERIFY_STATEMENT_FAILED
    assert STATEMENT_FAILED in build_report(record, report, list_names=False).notice


COUNTED_SENTENCES = {
    "counted": "The run statement says the server counted this record's scanner results",
    "no_scanner_results": "The run statement says this record holds no scanner result to count",
    "not_counted_for_this_activity": (
        "The run statement says the server does not count the scanner results of this kind of change, "
        "so they are the pipeline's word"
    ),
}


@pytest.mark.parametrize("value", sorted(COUNTED_SENTENCES))
def test_the_run_statement_line_only_attributes_the_counting_of_scanner_results_to_the_statement(
    value: str, tmp_path: Path
) -> None:
    """Whatever the statement says, whether or not the record holds scanner results, the line says only that the
    statement says it."""
    report = verify_record(
        load_record(sample_record_folder(RECORD, tmp_path)),
        signing_keys_source(),
        _statement(RECORD),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    found = report.verification.run_statement
    assert found is not None
    statement = found.model_copy(update={"scanner_results_counted": value})
    verification = report.verification.model_copy(update={"run_statement": statement})
    line = statement_line(verification)
    assert line.endswith(". " + COUNTED_SENTENCES[value])
    assert not line.endswith(".")


def test_the_run_statement_line_says_nothing_of_counting_when_the_statement_gives_none(tmp_path: Path) -> None:
    report = verify_record(
        load_record(sample_record_folder(RECORD, tmp_path)),
        signing_keys_source(),
        _statement(RECORD),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    found = report.verification.run_statement
    assert found is not None
    statement = found.model_copy(update={"scanner_results_counted": None})
    verification = report.verification.model_copy(update={"run_statement": statement})
    assert "scanner results" not in statement_line(verification)


def test_a_signed_statement_names_the_key_and_the_server_and_operator_of_the_signing_keys_file() -> None:
    file = signing_keys_source().required_file()
    line = claims_module._signed_by(StatementTrustRoot(key_id="dev-run-statements"), file, None)
    assert line == signed_by("dev-run-statements", file).rstrip(".")
    assert "key dev-run-statements" in line
    assert f"for the server {file.server}." in line and f"names {file.operator} as the server's operator" in line


def test_a_signing_key_with_no_signing_keys_file_read_is_a_fault_of_this_build() -> None:
    with pytest.raises(EvaluatorError):
        claims_module._signed_by(StatementTrustRoot(key_id="dev-run-statements"), None, None)


def _paragraphs(built: Any) -> list[str]:
    return [block.text for section in built.sections for block in section.blocks if hasattr(block, "text")]


def test_the_run_statement_line_names_the_signed_parts_the_record_keeps_no_copy_of(tmp_path: Path) -> None:
    report = verify_record(
        load_record(sample_record_folder(RECORD, tmp_path)),
        signing_keys_source(),
        _statement(RECORD),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    found = report.verification.run_statement
    assert found is not None
    part = PartNotCompared(stage="pre_deploy", part="apply_job_details")
    statement = found.model_copy(update={"not_compared": [part], "scanner_results_counted": None})
    verification = report.verification.model_copy(update={"run_statement": statement})
    assert statement_line(verification).endswith(
        ". Not compared, because the record keeps no copy: pre-deploy apply job details"
    )


def test_the_run_statement_line_says_why_the_server_reissued_a_statement_that_replaces_another(tmp_path: Path) -> None:
    report = verify_record(
        load_record(sample_record_folder(RECORD, tmp_path)),
        signing_keys_source(),
        _statement(RECORD),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    found = report.verification.run_statement
    assert found is not None
    reissued = json.loads(
        (VECTORS / "reports" / "iac" / "verification_report_reissued_run_statement.json").read_bytes()
    )
    replaced = reissued["run_statement"]["replaces"]
    statement = found.model_copy(
        update={"replaces": ReportedReplacement.model_validate(replaced), "scanner_results_counted": None}
    )
    verification = report.verification.model_copy(update={"run_statement": statement})
    sentence = render(
        DISPLAY_WORDS.reissued_run_statement[replaced["reason"]],
        {
            "replaced_digest": replaced["digest"],
            "replaced_key_id": replaced["key_id"],
            "reissued_at": replaced["reissued_at"],
        },
    )
    assert statement_line(verification).endswith(". " + sentence.rstrip("."))


def test_a_statement_that_replaces_none_never_says_it_was_reissued(tmp_path: Path) -> None:
    report = verify_record(
        load_record(sample_record_folder(RECORD, tmp_path)),
        signing_keys_source(),
        _statement(RECORD),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert report.verification.run_statement is not None
    assert report.verification.run_statement.replaces is None
    assert "re-issued" not in statement_line(report.verification)


def test_a_statement_that_does_not_hold_never_says_it_was_reissued(tmp_path: Path) -> None:
    report = verify_record(
        load_record(sample_record_folder(RECORD, tmp_path)),
        signing_keys_source(),
        _statement(RECORD),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    found = report.verification.run_statement
    assert found is not None
    reissued = json.loads(
        (VECTORS / "reports" / "iac" / "verification_report_reissued_run_statement.json").read_bytes()
    )
    replaces = ReportedReplacement.model_validate(reissued["run_statement"]["replaces"])
    statement = found.model_copy(update={"replaces": replaces})
    level = report.verification.trust_level.model_copy(update={"reason": "run_statement_does_not_hold"})
    verification = report.verification.model_copy(update={"run_statement": statement, "trust_level": level})
    line = statement_line(verification)
    assert line.startswith("DOES NOT HOLD")
    assert "re-issued" not in line


def test_the_first_line_names_a_manifest_only_for_a_record_read_from_a_record_package(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    packaged = verify_record(
        load_record(_package(tmp_path)),
        signing_keys_source(),
        _statement(RECORD),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    render_text(packaged, NO_NOTES)
    assert capsys.readouterr().out.splitlines()[0] == VERIFY_SIGNED.format(server=SERVER)
    unit_folder = load_record(sample_record_folder(RECORD, tmp_path / "unit"))
    render_text(
        verify_record(
            unit_folder,
            signing_keys_source(),
            _statement(RECORD),
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ),
        NO_NOTES,
    )
    first_line = capsys.readouterr().out.splitlines()[0]
    assert first_line == VERIFY_SIGNED_NO_MANIFEST.format(server=SERVER) and "manifest" not in first_line
