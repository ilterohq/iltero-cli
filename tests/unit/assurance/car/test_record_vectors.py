"""The record vectors of the pinned contract: the CLI reads every record the contract accepts and refuses every other.

The contract ships sample records, cases that change one of them so it must
be refused, and cases that change one so it must still be accepted. A
consumer that fails one of them must fail its build.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest_of, now_rfc3339_milliseconds
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.trust import read_signing_keys_file
from iltero_schemas.vectors import HAND_MADE_RECORDS, kept_files_of, kept_files_of_case
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import PACKAGED_RECORD, run_statement_vector_keys
from iltero_schemas.vectors.vector_signing_keys import LATER_VECTOR_SIGNING_KEYS_FILE, vector_signing_keys
from iltero_schemas.verifier import verification_report

from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.record_package import read_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.core.exceptions import IntegrityError, InvalidInputError
from iltero.core.exit_codes import ExitCode
from iltero.version import __version__
from tests.signing_keys_helper import give_signing_keys_file, signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder, write_kept_files

_VECTORS = Path(str(VECTORS))
_RECORDS = _VECTORS / "records"
_DIGESTS: dict[str, str] = json.loads((_RECORDS / "digests.json").read_text(encoding="utf-8"))


def _cases(folder: str) -> list[dict[str, Any]]:
    """Every case of a folder, from each ``cases.json`` in it, wherever the contract places one."""
    root = _VECTORS / folder
    cases: list[dict[str, Any]] = [
        case for path in sorted(root.rglob("cases.json")) for case in json.loads(path.read_text(encoding="utf-8"))
    ]
    return cases


# The last part of a JSON Pointer that names the place after a list's last item (RFC 6901). Setting it appends.
APPEND = "-"


def _slot(document: Any, pointer: str) -> tuple[Any, Any]:
    """The container a JSON Pointer points into, and the key or index within it. ``APPEND`` stays as it is."""
    *parents, last = [part.replace("~1", "/").replace("~0", "~") for part in pointer.split("/")[1:]]
    for key in parents:
        document = document[int(key)] if isinstance(document, list) else document[key]
    if not isinstance(document, list) or last == APPEND:
        return document, last
    return document, int(last)


def _changed(case: dict[str, Any]) -> dict[str, Any]:
    """The case's record, with its values set and removed by JSON Pointer."""
    document: dict[str, Any] = json.loads((_RECORDS / case["vector"]).read_text(encoding="utf-8"))
    for pointer, value in case["set"].items():
        target, key = _slot(document, pointer)
        if key == APPEND:
            target.append(value)
        else:
            target[key] = value
    for pointer in case["remove"]:
        target, key = _slot(document, pointer)
        del target[key]
    return document


def _written(tmp_path: Path, document: dict[str, Any]) -> Path:
    path = tmp_path / "car.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


# Every sample record as a check writes it. The packaged one cites the paths of its audit package instead.
_WRITTEN_RECORDS = sorted(name for name in _DIGESTS if name != PACKAGED_RECORD)


@pytest.mark.parametrize("name", _WRITTEN_RECORDS)
def test_every_sample_record_is_read_and_has_its_digest(name: str, tmp_path: Path) -> None:
    document = json.loads((_RECORDS / name).read_text(encoding="utf-8"))
    _, read = read_record(_written(tmp_path, document))
    assert digest_of(read) == _DIGESTS[name]


def test_a_packaged_record_is_not_read_as_a_record_a_check_wrote(tmp_path: Path) -> None:
    document = json.loads((_RECORDS / PACKAGED_RECORD).read_text(encoding="utf-8"))
    with pytest.raises(InvalidInputError, match="its own unit's folder"):
        read_record(_written(tmp_path, document))


@pytest.mark.parametrize("case", _cases("records_invalid"), ids=lambda case: case["name"])
def test_every_record_the_contract_refuses_is_refused(case: dict[str, Any], tmp_path: Path) -> None:
    """A record the contract refuses is unreadable (exit 5), or fails its integrity checks (exit 9) when only
    values a reader can recompute are wrong."""
    with pytest.raises((InvalidInputError, IntegrityError)) as refused:
        read_record(_written(tmp_path, _changed(case)))
    assert case["message"] in refused.value.message


@pytest.mark.parametrize("case", _cases("records_valid"), ids=lambda case: case["name"])
def test_every_changed_record_the_contract_accepts_is_read(case: dict[str, Any], tmp_path: Path) -> None:
    read_record(_written(tmp_path, _changed(case)))


@pytest.mark.parametrize("case", _cases("records_integrity_failed"), ids=lambda case: case["name"])
def test_every_record_that_fails_its_integrity_checks_is_an_integrity_failure_when_read(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An error's text is cut at a limit, so the file is named by a short path, as a user would name it.
    monkeypatch.chdir(tmp_path)
    (where, problem) = case["problems"][0]
    with pytest.raises(IntegrityError, match="The record fails its integrity checks") as refused:
        read_record(_written(tmp_path, _changed(case)).relative_to(tmp_path))
    assert f"{where} {problem}" in refused.value.message


@pytest.mark.parametrize("case", _cases("records_integrity_failed"), ids=lambda case: case["name"])
def test_verify_reports_every_integrity_problem_of_a_record_and_exits_nine(
    case: dict[str, Any], tmp_path: Path
) -> None:
    report = verify_record(
        load_record(_written(tmp_path, _changed(case))),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    found = [(problem.where, problem.message) for problem in report.problems]
    assert all((where, problem) in found for where, problem in case["problems"]), found


# The record of a run the server opened whose pre-deploy stage kept a commit review with a commit not reviewed.
NOT_REVIEWED_CASE = "iac_record_of_a_run_the_server_opened_keeping_its_commit_review_without_a_commit_review_check"


def test_the_verification_report_of_a_record_whose_commit_review_failed_is_the_contract_s(tmp_path: Path) -> None:
    """The record holds together here: verify found no problem with it. Only the report is built from it."""
    record = _case_record({"case": NOT_REVIEWED_CASE}, tmp_path)
    report = _held(record)
    expected = json.loads(
        (_VECTORS / "reports" / "iac" / "verification_report_commit_not_reviewed.json").read_text(encoding="utf-8")
    )
    assert report.model_dump(mode="json", by_alias=True)["record"] == expected["record"]
    assert report.properties.model_dump(mode="json") == expected["properties"]


def _case_record(source: dict[str, str], tmp_path: Path) -> Record:
    """The record an expected-result case names: a sample record, or the record a ``records_valid`` case gives, laid
    out with the files it kept at the paths its register names, as a record's folder holds them."""
    if "vector" in source:
        vector = source["vector"]
        document = json.loads((_RECORDS / vector).read_text(encoding="utf-8"))
        kept: Mapping[str, bytes] = kept_files_of(vector)
    else:
        (case,) = [case for case in _cases("records_valid") if case["name"] == source["case"]]
        document = _changed(case)
        kept = kept_files_of_case(case)
    write_kept_files(tmp_path, kept)
    path = tmp_path / "car.json"
    path.write_bytes(canonical_bytes(document))
    return load_record(path)


def _held(record: Record) -> VerificationReport:
    """The contract's report of a record that holds together: the reader's own checks found no problem with it."""
    return verification_report(
        record.car,
        record_kept_files(record),
        other_records=(),
        every_accepted_record_required=False,
        records_given_with_a_wrong_file=(),
        records_not_read=(),
        reader_checks_hold=True,
        unpackaged_paths=None,
        statement=None,
        signing_keys_file=vector_reader_signing_keys_file(),
        signature_check=es256_signature_verifies,
        verifier_version=__version__,
        verified_at=now_rfc3339_milliseconds(),
    ).report


def _report_of(record: Record) -> dict[str, Any]:
    """The report's properties, for a record that holds together: verify found no problem with it."""
    report = _held(record)
    properties: dict[str, Any] = report.properties.model_dump(mode="json")
    return properties


def _written_by_the_cli(case: dict[str, Any]) -> bool:
    """Whether the case's record is a sample record the CLI wrote, read with the run statement or operator file the case
    names. A hand-made record and a ``records_valid`` case are built by the contract's own vectors, which test their
    results there."""
    vector = case["record"].get("vector")
    return vector is not None and vector not in HAND_MADE_RECORDS


def _expected_cases() -> list[Any]:
    cases = [pytest.param(case, id=case["name"]) for case in _cases("reports_expected") if _written_by_the_cli(case)]
    # The filter must leave cases: a vector shape that empties it would otherwise pass as a skip.
    assert cases, "no expected result names a record the CLI wrote"
    return cases


@pytest.mark.parametrize("case", _expected_cases())
def test_each_property_of_a_record_the_cli_wrote_gets_the_result_the_contract_expects(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The CLI's own verify path, from the record's folder with the files it kept, gives the contract's result. A case
    may name the run statement the record is read with, a later issue of the signing keys file, or no file at all."""
    named = case.get("run_statement")
    # A reader of a statement also holds the run statement keys; a reader of a record alone holds the record's keys.
    keys = vector_signing_keys() if named is None else run_statement_vector_keys()
    if case.get("signing_keys_file_issued_later"):
        later = read_signing_keys_file(LATER_VECTOR_SIGNING_KEYS_FILE.read_bytes(), development=True)
        give_signing_keys_file(monkeypatch, later)
    elif not case.get("no_signing_keys_file"):
        trust_keys(monkeypatch, keys)
    record = load_record(sample_record_folder(case["record"]["vector"], tmp_path / "record"))
    statement = None if named is None else (_VECTORS / "run_statements" / named["vector"]).read_bytes()
    report = verify_record(
        record, signing_keys_source(), statement, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    if not case.get("no_signing_keys_file"):
        assert report.problems == (), report.problems
    result = report.verification.properties.model_dump(mode="json")[case["property"]]
    assert (result["state"], result["reason"]) == (case["state"], case["reason"]), case["why"]


@pytest.mark.parametrize(
    ("report", "record"),
    [
        ("iac/verification_report.json", {"vector": "iac/local_run.json"}),
        ("iac/verification_report_commit_not_reviewed.json", {"case": NOT_REVIEWED_CASE}),
        ("image/verification_report_build.json", {"vector": "image/local_run_build_with_a_build_commit.json"}),
    ],
)
def test_every_sample_report_is_reproduced_with_its_details(
    report: str, record: dict[str, str], tmp_path: Path
) -> None:
    expected = json.loads((_VECTORS / "reports" / report).read_text(encoding="utf-8"))
    assert _report_of(_case_record(record, tmp_path)) == expected["properties"]
