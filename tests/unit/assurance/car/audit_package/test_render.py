"""What the command prints for an audit package, as text and as JSON."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.display import DISPLAY_WORDS, render
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID

from iltero.assurance.car.report.display import (
    audit_package_checks,
    audit_package_does_not_show,
    audit_package_signed_by,
    compliance_sentence,
    no_run_in_audit_package,
    replaced_audit_package,
    server_file_sentence,
    signed_by,
)
from iltero.assurance.car.report.display_period import period_report_does_not_show
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.audit_package.packages import (
    ARCHIVES,
    NO_RUN_LIST,
    OPERATOR_KEY_ID,
    archive_cases,
    run_cli,
    second_server_keys_file,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    vector_trust,
    verify_argv,
)

SAMPLE_CASE = next(case for case in archive_cases() if case["name"] == "a_package_with_its_files")
SAMPLE = ARCHIVES / SAMPLE_CASE["archive"]
REISSUED = next(case for case in archive_cases() if case["name"] == "a_package_made_again_with_its_files")


@pytest.fixture
def sample_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> str:
    trust_these_keys(monkeypatch, vector_trust("development"))
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SAMPLE))
    assert code == NO_RUN_LIST
    return out


@pytest.fixture
def sample_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    trust_these_keys(monkeypatch, vector_trust("development"))
    _, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SAMPLE, "--format", "json"))
    document: dict[str, Any] = json.loads(out)
    return document


def test_each_file_the_server_added_is_printed_with_its_digest_and_size_and_the_contract_s_words(
    sample_output: str, sample_json: dict[str, Any]
) -> None:
    listed = {file["path"]: file for file in SAMPLE_CASE["files"]}
    for entry in sample_json["server_files"]:
        assert entry["sentence"] == server_file_sentence()
        assert (entry["path"] in listed) and entry["size"] == listed[entry["path"]]["size"]
        assert entry["digest"].startswith("sha256:")
        assert (
            f"{entry['path']} {entry['digest']} {entry['size']}: {server_file_sentence()}" in sample_output.splitlines()
        )
    assert [entry["path"] for entry in sample_json["server_files"]] == ["server-file-1.json", "server-file-2.bin"]


def test_a_package_with_no_run_says_so_in_the_contract_s_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path, with_run=False)
    _, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive))
    assert no_run_in_audit_package() in out.splitlines()
    _, as_json, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive, "--format", "json"))
    document = json.loads(as_json)
    assert (document["no_run"], document["runs"]) == (no_run_in_audit_package(), [])


def test_what_verifying_checks_is_printed_once_and_last_followed_by_what_it_does_not_show(sample_output: str) -> None:
    lines = sample_output.splitlines()
    closing = [
        audit_package_checks(),
        compliance_sentence(),
        *audit_package_does_not_show(),
        *period_report_does_not_show(),
    ]
    assert lines[-len(closing) :] == closing
    assert lines.count(audit_package_checks()) == 1


def test_every_sentence_of_what_verifying_does_not_show_are_printed_in_the_contract_s_order(
    sample_output: str, sample_json: dict[str, Any]
) -> None:
    sentences = [render(entry, {}) for entry in DISPLAY_WORDS.audit_package.does_not_show]
    assert len(sentences) == 7
    lines = sample_output.splitlines()
    start = lines.index(sentences[0])
    assert lines[start : start + 7] == sentences
    assert sample_json["does_not_show"] == sentences
    assert sample_json["checks"] == render(DISPLAY_WORDS.audit_package.checks, {})


def test_no_count_and_no_overall_verified_is_printed(sample_output: str) -> None:
    assert not re.search(r"\b\d+ (runs?|records?|files?|packages?)\b", sample_output)
    assert not re.search(r"(?i)^verified|all runs|package verified|everything verified", sample_output, re.MULTILINE)


def test_the_json_has_the_package_its_files_its_runs_and_the_closing_sentences(sample_json: dict[str, Any]) -> None:
    assert set(sample_json) == {
        "package",
        "refusal",
        "server_files",
        "no_run",
        "runs",
        "given_files",
        "population",
        "coverage_gap_causes",
        "checks",
        "does_not_show",
        "checked_by",
        "signing_keys_file",
        "signing_keys_file_notes",
        "period_report",
        "records_counted",
        "files_written",
        "files_not_written",
        "period_report_does_not_show",
    }
    assert sample_json["refusal"] is None and sample_json["no_run"] is None
    assert [file["path"] for file in sample_json["server_files"]] == ["server-file-1.json", "server-file-2.bin"]
    assert [run["folder"] for run in sample_json["runs"]] == ["0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"]


def test_the_package_s_own_fields_are_printed_as_the_server_states_them(
    sample_output: str, sample_json: dict[str, Any]
) -> None:
    package = sample_json["package"]
    assert package["statement_digest"] == SAMPLE_CASE["statement_digest"]
    assert {key: package[key] for key in ("package_id", "server", "organization_id", "period_start", "period_end")} == {
        "package_id": "6e0a1f52-9b3d-4c7e-8a41-5d2c7f9e0b13",
        "server": "development",
        "organization_id": "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46",
        "period_start": "2026-10-01T00:00:00Z",
        "period_end": "2026-11-01T00:00:00Z",
    }
    assert package["issued_at"] == "2026-11-02T00:00:00Z"
    lines = sample_output.splitlines()
    assert "  Package id: 6e0a1f52-9b3d-4c7e-8a41-5d2c7f9e0b13" in lines
    assert (
        "  Server: development (as the server states it, and not compared with anything outside the package)" in lines
    )
    assert (
        "  Organization: c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46 "
        "(as the server states it, and not compared with the organization of whoever checks the package)" in lines
    )
    assert (
        "  Period: from 2026-10-01T00:00:00Z up to, but not including, 2026-11-01T00:00:00Z "
        "(as the server states it, and not compared with anything outside the package)" in lines
    )
    assert (
        "  Issued at: 2026-11-02T00:00:00Z "
        "(as the server states it, and checked only to fall within the period in which its key is valid)" in lines
    )
    assert f"  Statement digest: {SAMPLE_CASE['statement_digest']}" in lines


def test_the_key_that_signed_the_package_and_each_run_statement_is_named_with_where_it_is_listed(
    sample_output: str, sample_json: dict[str, Any]
) -> None:
    file = signing_keys_source().required_file()
    package_signer = audit_package_signed_by(SAMPLE_CASE["key_id"], file)
    statement_signer = signed_by(SERVER_KEY_ID, file)
    assert package_signer in " ".join(sample_output.split())
    assert statement_signer in " ".join(sample_output.split())
    assert sample_json["package"]["signed_by"] == {"key_id": SAMPLE_CASE["key_id"], "sentence": package_signer}
    assert sample_json["runs"][0]["signed_by"] == {"key_id": SERVER_KEY_ID, "sentence": statement_signer}


def test_the_signer_is_named_with_the_server_and_the_operator_of_the_signing_keys_file_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, with_run=False, signer=(OPERATOR_KEY_ID, "operator.example"))
    # The keys file may not lie beside the package.
    (tmp_path / "keys").mkdir(mode=0o700)
    path = second_server_keys_file(tmp_path / "keys")
    argv = verify_argv(tmp_path, package.archive, "--signing-keys-file", str(path), "--format", "json")
    _, out, _ = run_cli(monkeypatch, capsys, *argv)
    signed_by_entry = json.loads(out)["package"]["signed_by"]
    assert signed_by_entry["key_id"] == OPERATOR_KEY_ID
    sentence = signed_by_entry["sentence"]
    assert "for the server operator.example." in sentence
    assert "names Example operator as the server's operator" in sentence
    assert digest(path.read_bytes()) in sentence


def test_a_re_issued_package_says_what_the_server_states_it_replaces_and_that_nothing_compared_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust(REISSUED["trust_set"]))
    archive = ARCHIVES / REISSUED["archive"]
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, archive))
    assert code == NO_RUN_LIST
    _, json_out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, archive, "--format", "json"))
    replaces = json.loads(json_out)["package"]["replaces"]
    expected = replaced_audit_package(replaces["reason"], replaces["digest"], replaces["key_id"])
    assert replaces["sentence"] == expected
    assert expected in " ".join(out.split())


def test_a_package_that_replaces_none_says_nothing_of_a_replacement(sample_json: dict[str, Any]) -> None:
    assert sample_json["package"]["replaces"] is None
