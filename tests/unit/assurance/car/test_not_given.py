"""What is said without a report when something needed was not given, and nothing else was wrong."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_bundles import KEY_NOT_IN_THE_TRUST_SET
from iltero_schemas.models.common.numbered_files import FileNotGiven
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID, vector_signing_keys

from iltero.assurance.bundle.signing_keys import SIGNING_KEYS_FILE_SETTING
from iltero.assurance.car.loaded_record import Problem, load_record
from iltero.assurance.car.not_given import not_given_sentences, unlisted_bundle_keys, with_key_words
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

DIGEST = "sha256:" + "a" * 64
MISSING = Problem("change.evaluations.0", FileNotGiven("is not given", DIGEST, "change.evaluations"))
SERVED = "iac/tracked_run_deployed.json"
BUNDLE_KEY = "dev-signing-key-vectors"


def _car(tmp_path: Path) -> CAR:
    return load_record(sample_record_folder(SERVED, tmp_path)).car


def _bundle_problem(car: CAR) -> Problem:
    index = next(
        i for i, ref in enumerate(car.evidence_refs) if ref.ref_id.startswith("plan") and "bundle" in ref.ref_id
    )
    return Problem(f"evidence_refs.{index}", KEY_NOT_IN_THE_TRUST_SET)


def _another_file(monkeypatch: pytest.MonkeyPatch) -> None:
    trust_keys(monkeypatch, {key_id: key for key_id, key in vector_signing_keys().items() if key_id == SERVER_KEY_ID})


def test_a_key_not_listed_is_named_with_the_file_s_server_and_the_next_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _another_file(monkeypatch)
    car = _car(tmp_path)
    assert unlisted_bundle_keys(car, signing_keys_source().keys()) == [BUNDLE_KEY]
    assert not_given_sentences([_bundle_problem(car)], car, signing_keys_source()) == (
        "The signature of an assertion bundle the server sent was not checked, "
        "because the signing keys file given for development does not "
        f"list key {BUNDLE_KEY}, which the bundle names as its signer. Ask the server's operator for the current "
        "signing keys file.",
    )


def test_with_no_file_the_option_and_the_setting_are_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SIGNING_KEYS_FILE_SETTING, raising=False)
    car = _car(tmp_path)
    (sentence,) = not_given_sentences([_bundle_problem(car)], car, signing_keys_source()) or ()
    assert "because no signing keys file was given" in sentence and f"names key {BUNDLE_KEY}" in sentence
    assert "--signing-keys-file or ILTERO_SIGNING_KEYS_FILE" in sentence


def test_a_problem_is_shown_in_the_cli_s_words_and_still_read_in_the_contract_s(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _another_file(monkeypatch)
    car = _car(tmp_path)
    (problem,) = with_key_words([_bundle_problem(car)], car, signing_keys_source())
    assert problem.message == KEY_NOT_IN_THE_TRUST_SET and problem.not_given
    assert KEY_NOT_IN_THE_TRUST_SET not in str(problem)
    assert f"does not list key {BUNDLE_KEY}" in str(problem)


def test_a_file_not_given_is_named(tmp_path: Path) -> None:
    (sentence,) = not_given_sentences([MISSING], _car(tmp_path), signing_keys_source()) or ()
    assert MISSING.where in sentence and DIGEST in sentence


def test_both_are_said_together(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _another_file(monkeypatch)
    car = _car(tmp_path)
    key, files = not_given_sentences([_bundle_problem(car), MISSING], car, signing_keys_source()) or ("", "")
    assert key.startswith("The signature of an assertion bundle the server sent was not checked") and DIGEST in files


def test_a_real_failure_among_them_gives_no_sentence(tmp_path: Path) -> None:
    car = _car(tmp_path)
    problems = [_bundle_problem(car), Problem("events.json", "changed")]
    assert not_given_sentences(problems, car, signing_keys_source()) is None


def test_no_problem_gives_no_sentence(tmp_path: Path) -> None:
    assert not_given_sentences([], _car(tmp_path), signing_keys_source()) is None
