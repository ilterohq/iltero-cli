"""The contract's population table and period report cases, made into archives and folders the command reads.

A case names where its package comes from (``audit_package_population_inputs``). An archive of the vectors and a
package of run lists are read as they are. The records of ``record_vectors`` cases are packed into an archive signed
with the throwaway key, which lists exactly the files the contract lists, so the statement digest is the contract's
own.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest
from iltero_schemas.audit_package import packaged_runs, read_unsigned_audit_package
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.audit_package_archive_writer import archive, gzipped, member
from iltero_schemas.vectors.audit_package_given_inputs import given_files
from iltero_schemas.vectors.audit_package_population_inputs import (
    PERIOD_REPORT_VECTORS,
    POPULATION_TABLE_VECTORS,
    archive_files,
    case_package_inputs,
)

from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car.audit_package import unit_checks
from iltero.assurance.car.audit_package.package_files import (
    PERIOD_REPORT_FILE,
    POPULATION_FILE,
    UNSIGNED_PERIOD_REPORT_FILE,
    UNSIGNED_POPULATION_FILE,
)
from iltero.core.exceptions import InvalidInputError
from tests.unit.assurance.car.audit_package.packages import (
    ARCHIVES,
    STATEMENT_FILE,
    run_cli,
    signed_archive,
    throwaway_keys,
    trust_these_keys,
    vector_trust,
    verify_argv,
)
from tests.unit.assurance.car.run_list.vectors import run_list_trust, write_envelope

CASES: Final[list[dict[str, Any]]] = json.loads((POPULATION_TABLE_VECTORS / "cases.json").read_text(encoding="utf-8"))
REPORT_CASES: Final[list[dict[str, Any]]] = json.loads(
    (PERIOD_REPORT_VECTORS / "cases.json").read_text(encoding="utf-8")
)
RUN_LISTS_CASES: Final = Path(str(POPULATION_TABLE_VECTORS)).parent / "audit_packages_with_run_lists" / "cases.json"
# The cases whose source is an archive, a package of run lists, and records of the vectors.
ARCHIVE_CASES: Final = [case for case in CASES if case["source"]["kind"] == "archive"]
RUN_LIST_CASES: Final = [case for case in CASES if case["source"]["kind"] == "run_lists_case"]
RECORD_CASES: Final = [case for case in CASES if case["source"]["kind"] == "record_vectors"]
UNSIGNED_CASES: Final = [case for case in CASES if case["source"]["kind"] == "unsigned_archive"]
UNSIGNED_ARCHIVES: Final = Path(str(POPULATION_TABLE_VECTORS)).parent / "unsigned_audit_package_archives"
RUN_LISTS: Final = Path(str(POPULATION_TABLE_VECTORS)).parent / "run_lists"


@dataclass(frozen=True)
class CaseFiles:
    """What the command is given for a case: the archive, the run lists and the folder of cited files, if any."""

    archive: Path
    run_lists: tuple[Path, ...] = ()
    given: Path | None = None


def _write_given(folder: Path, given: dict[str, bytes]) -> Path:
    for key, data in given.items():
        target = folder / key
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _compact(document: Any) -> bytes:
    return json.dumps(document, separators=(",", ":")).encode()


def _archive_case(case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CaseFiles:
    source = case["source"]
    trust_these_keys(monkeypatch, vector_trust("development"))
    package, files = archive_files(source["archive"], "development", es256_signature_verifies)
    _, given_source = archive_files(source["given_from"], "development", es256_signature_verifies)
    given = given_files(packaged_runs(package), files, given_source, source["given"])
    return CaseFiles(ARCHIVES / source["archive"], given=_write_given(tmp_path / "given", given))


def _unsigned_case(case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CaseFiles:
    source = case["source"]
    keys: dict[str, SigningKey] = {**vector_trust("development"), **run_list_trust("development")}
    trust_these_keys(monkeypatch, keys)
    path = UNSIGNED_ARCHIVES / source["archive"]
    with path.open("rb") as handle:
        opened = read_unsigned_audit_package(handle)
        files = {file.path: b"".join(file.chunks) for file in opened.files()}
    if source["given_from"] is not None:
        _, cited = archive_files(source["given_from"], "development", es256_signature_verifies)
    else:
        record = source["given_from_record"]
        cited = {f"runs/{record['run_id']}/{name}": data for name, data in kept_files_of(record["record"]).items()}
    given = given_files(packaged_runs(opened.package), files, cited, source["given"])
    lists = tuple(
        write_envelope(tmp_path, f"given-{name}", json.loads((RUN_LISTS / name).read_bytes()))
        for name in source["given_run_lists"]
    )
    return CaseFiles(path, lists, _write_given(tmp_path / "given", given))


def _run_list_case(case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CaseFiles:
    wanted = case["source"]["case"]
    found = next(each for each in json.loads(RUN_LISTS_CASES.read_text(encoding="utf-8")) if each["name"] == wanted)
    keys: dict[str, SigningKey] = {**vector_trust("development"), **run_list_trust("development")}
    trust_these_keys(monkeypatch, keys)
    members = [member(STATEMENT_FILE, _compact(found["package"]))]
    members += [member(name, _compact(each)) for name, each in sorted(found["files"].items())]
    path = tmp_path / "package.tar.gz"
    path.write_bytes(gzipped(archive(members)))
    given = tuple(write_envelope(tmp_path, f"given-{i}.json", each) for i, each in enumerate(found["given_run_lists"]))
    return CaseFiles(path, given)


def _record_case(case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CaseFiles:
    files, predicate, given = case_package_inputs(case)
    # The key that signs the package belongs to the server the package names.
    # A case may hold the reader's file to be an earlier issue, which does not list some keys.
    not_listed = case["source"].get("keys_not_listed", [])
    keys = {key_id: key for key_id, key in throwaway_keys(predicate.server).items() if key_id not in not_listed}
    trust_these_keys(monkeypatch, keys)
    path = signed_archive(tmp_path, files, predicate)
    return CaseFiles(path, given=_write_given(tmp_path / "given", given))


def case_files(case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CaseFiles:
    """The files the command is given for ``case``, with every key the case needs trusted."""
    kinds = {
        "archive": _archive_case,
        "unsigned_archive": _unsigned_case,
        "run_lists_case": _run_list_case,
        "record_vectors": _record_case,
    }
    return kinds[case["source"]["kind"]](case, tmp_path, monkeypatch)


def output_names(case: dict[str, Any]) -> tuple[str, str]:
    """The names of the population table and the period report ``--out`` writes for ``case``."""
    if case["source"]["kind"] == "unsigned_archive":
        return UNSIGNED_POPULATION_FILE, UNSIGNED_PERIOD_REPORT_FILE
    return POPULATION_FILE, PERIOD_REPORT_FILE


def run_case(
    case: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *options: str,
) -> tuple[int, dict[str, Any], Path]:
    files = case_files(case, tmp_path, monkeypatch)
    out = tmp_path / "out"
    argv = ["--out", str(out), "--format", "json", *options]
    if case["source"]["kind"] == "unsigned_archive":
        argv.append("--unsigned")
    for path in files.run_lists:
        argv += ["--run-list", str(path)]
    if files.given is not None:
        argv += ["--cited-files", str(files.given)]
    if case["name"] == "a_record_whose_check_could_not_be_finished":
        # The check cannot be made to fail on a package, so it is made to fail here, as an error the CLI reports.
        def fail(*args: Any, **kwargs: Any) -> None:
            raise InvalidInputError("the record could not be verified")

        monkeypatch.setattr(unit_checks, "verify_record", fail)
    code, text, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, files.archive, *argv))
    return code, json.loads(text), out
