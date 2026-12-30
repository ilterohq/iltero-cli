"""``iltero image admission check``: each case of the contract's admission vectors gives its decision and exit code, and
a file the CLI cannot read, or a decision that fails, never admits."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.admission import AdmissionDecision, admit_image
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS
from iltero_schemas.models.image.attached_build_record import ATTACHED_BUILD_RECORD_LIMITS
from iltero_schemas.vectors.vector_admission import ADMISSION_CASES, case_inputs
from iltero_schemas.vectors.vector_signing_keys import VECTOR_SIGNING_KEYS_FILE
from iltero_schemas.vectors.vector_trust_sets import RUN_STATEMENT_TRUST_SETS, vector_trust_sets
from typer.testing import CliRunner, Result

from iltero.assurance.image.build import admission
from iltero.assurance.image.build.admission import MAX_EXPECTATIONS_BYTES
from iltero.cli import app
from iltero.core.exceptions import IlteroError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import trust_keys
from tests.unit.cloud.signing import signing_keys_bytes, write_signing_keys

runner = CliRunner()
CASES: dict[str, dict[str, Any]] = {
    case["name"]: case for case in json.loads(ADMISSION_CASES.read_text(encoding="utf-8"))
}
TRUST_SETS = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
ADMITTED = "admitted_by_the_index_digest"


def case_argv(case: dict[str, Any], folder: Path) -> list[str]:
    """Write the files of the admission vector ``case`` under ``folder`` and return the command that decides on it."""
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)
    manifest, record, statement = case_inputs(case)
    paths = {name: folder / f"{name}.json" for name in ("manifest", "record", "statement", "expectations")}
    paths["manifest"].write_bytes(manifest)
    paths["record"].write_bytes(record)
    paths["statement"].write_bytes(statement)
    paths["expectations"].write_bytes(canonical_bytes(case["expectations"]))
    # Only this user may write the files and their folder, whatever the umask, so the CLI trusts the expectations.
    for path in paths.values():
        path.chmod(0o600)
    options = [part for name, path in paths.items() for part in (f"--{name}", str(path))]
    return ["image", "admission", "check", "--image", case["image_digest"], *options]


def _code(result: Result) -> int:
    """The code the command exits with: an error the CLI raises maps to its own code."""
    return result.exception.code if isinstance(result.exception, IlteroError) else result.exit_code


def _trust(monkeypatch: pytest.MonkeyPatch, case: dict[str, Any]) -> None:
    """Give the signing keys file that lists the keys the case's statement is checked under."""
    trust_keys(monkeypatch, TRUST_SETS[case["trust_set"]])


@pytest.mark.parametrize("name", sorted(CASES))
def test_each_vector_case_gives_its_decision_and_exit_code(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = CASES[name]
    _trust(monkeypatch, case)
    result = runner.invoke(app, [*case_argv(case, tmp_path), "--format", "json"])
    document = json.loads(result.stdout)
    # The signing keys file is named beside the contract's decision fields, which stay as they are.
    assert document.pop("signing_keys_file")["server"] == "development"
    assert isinstance(document.pop("signing_keys_file_notes"), list)
    assert document == case["expected"]
    assert result.exit_code == (ExitCode.OK if case["expected"]["admitted"] else ExitCode.ASSERTION_FAILED)


def test_text_output_says_the_image_is_admitted_and_names_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = CASES[ADMITTED]
    _trust(monkeypatch, case)
    result = runner.invoke(app, case_argv(case, tmp_path))
    assert result.exit_code == ExitCode.OK
    assert result.stdout.startswith("Admitted: the run statement signed by")
    assert case["expected"]["run_id"] in result.stdout


def test_text_output_says_why_an_image_is_not_admitted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case = CASES["build_on_another_server"]
    _trust(monkeypatch, case)
    result = runner.invoke(app, case_argv(case, tmp_path))
    assert result.exit_code == ExitCode.ASSERTION_FAILED
    assert result.stdout.startswith(f"Not admitted: {case['expected']['sentence']}.")


def test_admission_with_no_signing_keys_file_is_a_usage_error_that_names_the_option_and_the_setting(
    tmp_path: Path,
) -> None:
    result = runner.invoke(app, case_argv(CASES[ADMITTED], tmp_path))
    assert _code(result) == ExitCode.USAGE_ERROR
    assert isinstance(result.exception, IlteroError)
    assert "--signing-keys-file or ILTERO_SIGNING_KEYS_FILE" in result.exception.message


def test_a_development_signing_keys_file_is_refused(tmp_path: Path) -> None:
    """Nothing turns development keys on: the CLI's own reader refuses the vectors' development file."""
    path = _signing_keys_file(tmp_path / "keys", VECTOR_SIGNING_KEYS_FILE.read_bytes())
    result = runner.invoke(app, [*case_argv(CASES[ADMITTED], tmp_path / "files"), "--signing-keys-file", str(path)])
    assert _code(result) == ExitCode.INVALID_INPUT
    assert isinstance(result.exception, IlteroError)
    assert "development key" in result.exception.message


def test_an_image_that_is_not_a_digest_is_a_usage_error(tmp_path: Path) -> None:
    argv = case_argv(CASES[ADMITTED], tmp_path)
    argv[argv.index("--image") + 1] = "registry.example/app:latest"
    assert _code(runner.invoke(app, argv)) == ExitCode.USAGE_ERROR


def test_a_manifest_past_its_limit_is_refused_unread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    trust_keys(monkeypatch)
    argv = case_argv(CASES[ADMITTED], tmp_path)
    (tmp_path / "manifest.json").write_bytes(b" " * (ATTACHED_BUILD_RECORD_LIMITS.max_bytes + 1))
    assert _code(runner.invoke(app, argv)) == ExitCode.INVALID_INPUT


def test_expectations_with_an_unknown_field_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    trust_keys(monkeypatch)
    case = CASES[ADMITTED]
    argv = case_argv(case, tmp_path)
    (tmp_path / "expectations.json").write_bytes(canonical_bytes({**case["expectations"], "allow_all": True}))
    result = runner.invoke(app, argv)
    assert _code(result) == ExitCode.INVALID_INPUT
    assert isinstance(result.exception, IlteroError)
    assert "allow_all" in result.exception.message


def test_expectations_that_allow_no_source_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    trust_keys(monkeypatch)
    case = CASES[ADMITTED]
    argv = case_argv(case, tmp_path)
    (tmp_path / "expectations.json").write_bytes(canonical_bytes({**case["expectations"], "allowed_sources": []}))
    assert _code(runner.invoke(app, argv)) == ExitCode.INVALID_INPUT


def test_a_decision_that_fails_is_not_admitted_and_exits_4(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case = CASES[ADMITTED]
    _trust(monkeypatch, case)

    def fails(*args: object, **kwargs: object) -> None:
        raise RuntimeError("the decision broke")

    monkeypatch.setattr(admission, "admit_image", fails)
    result = runner.invoke(app, case_argv(case, tmp_path))
    assert _code(result) == ExitCode.EVALUATOR_ERROR
    assert isinstance(result.exception, IlteroError)
    assert result.exception.message.startswith("Not admitted")
    assert "the decision broke" not in result.exception.message


def test_an_image_digest_with_a_trailing_newline_is_a_usage_error(tmp_path: Path) -> None:
    argv = case_argv(CASES[ADMITTED], tmp_path)
    argv[argv.index("--image") + 1] += "\n"
    assert _code(runner.invoke(app, argv)) == ExitCode.USAGE_ERROR


def _expectations_with_a_key_twice(case: dict[str, Any]) -> bytes:
    document = canonical_bytes(case["expectations"]).decode()
    return ('{"organization_id":"' + case["expectations"]["organization_id"] + '",' + document[1:]).encode()


# Each refused file: its name, its content, and the end of the message that refuses it.
REFUSED_FILES = {
    "a record past its limit": (
        "record.json",
        lambda case: b" " * (RECORD_LIMITS.max_bytes + 1),
        f"larger than {RECORD_LIMITS.max_bytes} bytes.",
    ),
    "expectations past their limit": (
        "expectations.json",
        lambda case: b" " * (MAX_EXPECTATIONS_BYTES + 1),
        f"larger than {MAX_EXPECTATIONS_BYTES} bytes.",
    ),
    "expectations that are not JSON": (
        "expectations.json",
        lambda case: b"server: development",
        "line 1 column 1 (char 0)",
    ),
    "expectations that give a key twice": (
        "expectations.json",
        _expectations_with_a_key_twice,
        "a key is given twice.",
    ),
}


@pytest.mark.parametrize("name", sorted(REFUSED_FILES))
def test_a_file_the_cli_does_not_accept_is_refused_before_the_decision(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch)
    case = CASES[ADMITTED]
    argv = case_argv(case, tmp_path)
    file_name, content, refusal = REFUSED_FILES[name]
    (tmp_path / file_name).write_bytes(content(case))
    result = runner.invoke(app, argv)
    assert _code(result) == ExitCode.INVALID_INPUT
    assert isinstance(result.exception, IlteroError)
    assert result.exception.message.endswith(refusal)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_expectations_another_user_could_replace_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    trust_keys(monkeypatch)
    argv = case_argv(CASES[ADMITTED], tmp_path)
    (tmp_path / "expectations.json").chmod(0o664)
    result = runner.invoke(app, argv)
    assert _code(result) == ExitCode.INVALID_INPUT
    assert isinstance(result.exception, IlteroError)
    assert "Another user could replace this file" in result.exception.message


def _signing_keys_file(folder: Path, content: bytes) -> Path:
    folder.mkdir(mode=0o700)
    path = folder / "signing-keys.json"
    path.write_bytes(content)
    path.chmod(0o600)
    return path


def test_the_keys_of_the_file_the_option_names_reach_the_decision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = CASES[ADMITTED]
    _trust(monkeypatch, case)
    path = _signing_keys_file(tmp_path / "keys", b"read by the replaced reader")
    given: dict[str, Any] = {}

    def recorded(*args: Any, **kwargs: Any) -> AdmissionDecision:
        given.update(kwargs)
        return admit_image(*args, **kwargs)

    monkeypatch.setattr(admission, "admit_image", recorded)
    result = runner.invoke(app, [*case_argv(case, tmp_path / "files"), "--signing-keys-file", str(path)])
    assert result.exit_code == ExitCode.OK
    assert given["keys"] == TRUST_SETS[case["trust_set"]]


@pytest.mark.parametrize("mode", [0o600, 0o664], ids=["not a signing keys file", "writable by its group"])
def test_a_signing_keys_file_the_cli_refuses_is_an_input_error(mode: int, tmp_path: Path) -> None:
    if mode != 0o600 and sys.platform == "win32":
        pytest.skip("POSIX file modes")
    path = _signing_keys_file(tmp_path / "keys", b"{}")
    path.chmod(mode)
    result = runner.invoke(app, [*case_argv(CASES[ADMITTED], tmp_path / "files"), "--signing-keys-file", str(path)])
    assert _code(result) == ExitCode.INVALID_INPUT


def test_an_expired_signing_keys_file_does_not_admit_and_exits_5(tmp_path: Path) -> None:
    path = write_signing_keys(tmp_path / "keys", signing_keys_bytes(expires_at="2026-11-15T00:00:00Z"))
    result = runner.invoke(app, [*case_argv(CASES[ADMITTED], tmp_path / "files"), "--signing-keys-file", str(path)])
    assert _code(result) == ExitCode.INVALID_INPUT
    assert isinstance(result.exception, IlteroError)
    assert "expired at 2026-11-15T00:00:00Z" in result.exception.message


def test_a_build_whose_bundle_key_is_revoked_is_not_admitted_and_is_said_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = CASES["build_whose_assertion_bundle_was_signed_with_a_revoked_key"]
    _trust(monkeypatch, case)
    result = runner.invoke(app, case_argv(case, tmp_path))
    assert result.exit_code == ExitCode.ASSERTION_FAILED
    said = " ".join(result.stdout.split())
    assert "Not admitted: the key " in said and "which signed the build's assertion bundle, was revoked at" in said
