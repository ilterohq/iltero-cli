"""The contract's kept-bundle cases, read the way ``record verify`` reads a record's folder.

Each case names a record, the values it changes in it, the tarballs its reader is given and the problems the
contract lists. The CLI finds each kept tarball in the record's folder, checks it with the trust set it ships and its
own signature check, lists each problem once, and says a stage's bundle was checked only when every check held.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event import Bundle
from iltero_schemas.models.common.kept_bundles import KEY_NOT_IN_THE_TRUST_SET, served_bundle_results
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys
from iltero_schemas.vectors.vector_trust_sets import KEPT_BUNDLE_TRUST_SETS, vector_trust_sets

from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car import replay
from iltero.assurance.car.kept_bundles import event_bundle_problems, served_bundle_ref
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Problem, Record, load_record
from iltero.assurance.car.record_package import CAR_FILE, read_record, record_package_name, write_record_package
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.run.explain import stage_word
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder, write_kept_files

_VECTORS = Path(str(VECTORS))
CASES: list[dict[str, Any]] = [
    case
    for change_type in ("iac", "image")
    for case in json.loads((_VECTORS / "kept_bundles" / change_type / "cases.json").read_text(encoding="utf-8"))
]
KEYS = vector_signing_keys()
TRUST_SETS = vector_trust_sets(KEPT_BUNDLE_TRUST_SETS)
SIGNED_BY = "which the signing keys file given lists for"


def _set(document: Any, pointer: str, value: Any) -> None:
    *parents, last = [part.replace("~1", "/").replace("~0", "~") for part in pointer.split("/")[1:]]
    for key in parents:
        document = document[int(key)] if isinstance(document, list) else document[key]
    document[int(last) if isinstance(document, list) else last] = copy.deepcopy(value)


def _recorded(case: dict[str, Any], tmp_path: Path) -> Record:
    """The case's record laid out as a record's folder, holding the tarballs the case gives its reader."""
    document = json.loads((_VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
    original = {ref["path"]: ref["digest"] for ref in document["evidence_refs"]}
    for pointer, value in case["set"].items():
        _set(document, pointer, value)
    root = write_kept_files(tmp_path, kept_files_of(case["vector"]))
    given = case["tarballs"]
    tarballs = [path for path in original if path.endswith("/bundle.tar.gz")]
    if given == "none":
        for path in tarballs:
            (root / path).unlink()
    elif given != "kept":
        data = base64.b64decode(given["base64"])
        named = given.get("digest", digest(data))
        for ref in document["evidence_refs"]:
            if ref["digest"] == named and ref["path"] in tarballs:
                (root / ref["path"]).write_bytes(data)
    path = tmp_path / "car.json"
    path.write_bytes(canonical_bytes(document))
    return load_record(path)


def _ids(case: dict[str, Any]) -> str:
    return f"{case['vector'].split('/')[0]}:{case['name']}"


@pytest.mark.parametrize("case", CASES, ids=_ids)
def test_the_cli_finds_each_kept_tarball_the_contract_checks_and_lists_its_problems(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, TRUST_SETS[case["trust_set"]])
    record = _recorded(case, tmp_path)
    trusted = TRUST_SETS[case["trust_set"]]
    found = served_bundle_results(
        record.car, record_kept_files(record).served_bundles, trusted, es256_signature_verifies
    )
    assert [list(problem) for problem in found.problems] == case["problems"]


@pytest.mark.parametrize("case", CASES, ids=_ids)
def test_verify_lists_each_kept_bundle_problem_once_and_notes_only_a_bundle_that_held(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, TRUST_SETS[case["trust_set"]])
    record = _recorded(case, tmp_path)
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    listed = [(problem.where, problem.message) for problem in report.problems]
    for where, what in case["problems"]:
        assert listed.count((where, what)) == 1, listed
    # The CLI's own rule never checks an evaluation that names a served bundle; the contract does.
    served = {where for where, _ in case["problems"]}
    own = [where for where, what in listed if where.endswith(".provenance.bundle") and "stage ran" in what]
    assert not [where for where in own if where not in served]
    trusted = TRUST_SETS[case["trust_set"]]
    found = served_bundle_results(
        record.car, record_kept_files(record).served_bundles, trusted, es256_signature_verifies
    )
    noted = {note.split(":", 1)[0] for note in report.notes if SIGNED_BY in note}
    assert noted == {served_bundle_ref(Stage(stage)) for stage in found.verified_stages}


def test_a_record_whose_bundles_all_held_notes_each_stage_s_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, KEYS)
    (case,) = [case for case in CASES if case["name"] == "record_as_kept" and case["vector"].startswith("iac/")]
    record = _recorded(case, tmp_path)
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    served = [stage for stage, entry in record.car.stages.items() if entry.execution.bundle is not None]
    signed = [note for note in report.notes if SIGNED_BY in note]
    assert len(signed) == len(served)


def test_a_file_that_lists_no_key_leaves_the_record_undecided_and_notes_no_bundle_as_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, {})
    (case,) = [case for case in CASES if case["name"] == "record_as_kept" and case["vector"].startswith("iac/")]
    report = verify_record(
        _recorded(case, tmp_path),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert not [note for note in report.notes if SIGNED_BY in note]
    # The record is not verified, and nothing is said to have failed.
    assert KEY_NOT_IN_THE_TRUST_SET in [problem.message for problem in report.problems]
    assert report.not_decided and report.only_unchecked and report.exit_code is ExitCode.INTEGRITY_FAILED


@pytest.mark.parametrize("change", ["another tarball digest", "no trusted key", "no signing keys file"])
def test_replay_checks_a_served_bundle_itself_before_it_loads_it(
    change: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Replay checks the kept bundle again before the evaluator takes a module from it, whatever verify found."""
    keys: Mapping[str, SigningKey] = KEYS
    trust_keys(monkeypatch, keys)
    record = load_record(sample_record_folder("iac/tracked_run_deployed.json", tmp_path / "folder"))
    recorded = record.car.stages[Stage.PLAN].execution.bundle
    assert recorded is not None
    if change == "another tarball digest":
        recorded = recorded.model_copy(update={"tarball_digest": "sha256:" + "1" * 64})
        expected = "the record does not keep the bundle the server sent this stage"
    elif change == "no signing keys file":
        recorded = recorded.model_construct(**{**dict(recorded), "signing_keys_file_digest": None})
        expected = "the stage names no signing keys file that the bundle the server sent was checked against"
    else:
        keys = {}
        trust_keys(monkeypatch, keys)
        expected = "The bundle is signed by key 'dev-signing-key-vectors', which the signing keys file does not list"
    found = replay._served(record, Stage.PLAN, [], recorded, keys, work_dir=tmp_path / "replay", base=tmp_path)
    assert isinstance(found, Problem) and found.message.startswith(expected), found


SERVER_RUNS = [
    "iac/tracked_run_deployed.json",
    "iac/tracked_run_post_verify.json",
    "iac/tracked_run_every_failure_excepted.json",
    "image/tracked_run_deploy_rolled_out.json",
]


@pytest.mark.parametrize("name", SERVER_RUNS)
def test_a_record_of_a_run_the_server_opened_verifies_as_a_folder_and_as_a_record_package(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A record package moves every file the record keeps, so each kept file is found by its name or its digest."""
    trust_keys(monkeypatch, KEYS)
    path = sample_record_folder(name, tmp_path / "folder")
    folder = verify_record(
        load_record(path), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert not folder.problems, folder.problems
    car, document = read_record(path)
    package = write_record_package(car, source_root=path.parent, dest=tmp_path / record_package_name(car))
    packaged = verify_record(
        load_record(package.directory / CAR_FILE),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert not packaged.problems, packaged.problems
    signed = [note for note in folder.notes if SIGNED_BY in note]
    assert signed and [note for note in packaged.notes if SIGNED_BY in note] == signed


def test_an_evaluation_that_names_a_bundle_this_cli_packed_in_a_stage_that_ran_a_served_one_is_a_problem(
    tmp_path: Path,
) -> None:
    """The contract checks each evaluation that names a served bundle. The CLI checks the others, so an evaluation
    that names a bundle this CLI packed, in a stage that ran the server's, is still refused."""
    record = load_record(sample_record_folder("iac/tracked_run_deployed.json", tmp_path))
    event = record.car.events[1]
    local = Bundle(kind="local_bundle", tarball_digest="sha256:" + "1" * 64, content_digest=None, key_id=None)
    changed = event.model_copy(update={"provenance": event.provenance.model_copy(update={"bundle": local})})
    car = record.car.model_copy(update={"events": [record.car.events[0], changed, *record.car.events[2:]]})
    stage = event.evaluation.stage.value
    assert event_bundle_problems(dataclasses.replace(record, car=car)) == [
        Problem("events.1.provenance.bundle", f"is not the bundle the {stage_word(stage)} stage ran")
    ]
    assert event_bundle_problems(record) == []
