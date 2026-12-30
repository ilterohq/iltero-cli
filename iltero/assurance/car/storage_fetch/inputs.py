"""The files to fetch, from one record or from an audit package.

Nothing here reads storage. A record must pass its integrity checks, and every run of a package must pass the checks
``audit package`` makes, before any key is worked out from them.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from iltero_schemas.audit_package import RECORD_FILE_NAME
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_file_storage import KeptFileStorage
from iltero_schemas.models.common.run_statement import RunClosePredicate
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS
from iltero_schemas.statement.reasons import KEY_NOT_TRUSTED

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.audit_package.read import SCRATCH_LABEL, unpack_audit_package
from iltero.assurance.car.audit_package.runs import RunResult, check_runs
from iltero.assurance.car.audit_package.unit_result import FAILED_STATES
from iltero.assurance.car.loaded_record import evidence_root
from iltero.assurance.car.record_package import read_record
from iltero.assurance.car.signer import Signer, signer_of, statement_signed_at
from iltero.assurance.car.storage_fetch.expected import Expected, expected_files
from iltero.assurance.car.storage_fetch.wanted import WantedFile, checked, wanted_file
from iltero.core.exceptions import IntegrityError
from iltero.core.fs import read_capped, resolve_scratch_dir
from iltero.core.scratch import scratch_run
from iltero.core.settings import IlteroSettings


@dataclass(frozen=True)
class FetchedRun:
    """A run of the package: its statement's digest, who signed it, and what it says of the run's storage."""

    run_id: str
    statement_digest: str
    signer: Signer
    storage: KeptFileStorage


@dataclass(frozen=True)
class FetchInput:
    """The files to fetch, and what names them. ``digest`` is the record's digest or the package statement's digest.
    ``signed`` is ``None`` for a record, and ``signer`` is set only for a signed package."""

    files: tuple[WantedFile, ...]
    runs: tuple[FetchedRun, ...]
    digest: str
    signed: bool | None
    signer: Signer | None
    # When the server signed the documents the files are named by. Empty for a record.
    signed_at: tuple[str, ...] = ()
    # The folder a given record's files are counted from, which may be above the record's own. ``None`` for a package.
    record_folder: Path | None = None


def _sizes(cars: Iterable[CAR]) -> dict[str, set[int]]:
    """The sizes the records name for each digest they cite."""
    sizes: defaultdict[str, set[int]] = defaultdict(set)
    for car in cars:
        for ref in car.evidence_refs:
            sizes[ref.digest].add(ref.size_bytes)
    return sizes


def from_record(path: Path) -> FetchInput:
    """The files the record at ``path`` cites, and the record itself by the digest of its bytes."""
    car, _ = read_record(path)
    data = read_capped(path, RECORD_LIMITS.max_bytes)
    if canonical_bytes(car.model_dump(mode="json", by_alias=True)) != data:
        raise IntegrityError(
            f"{path}: The file's bytes are not the standard (canonical) encoding of the record it holds."
        )
    sizes = _sizes([car])
    files = [
        wanted_file(car.run.id, ref.digest, ref.path, sizes[ref.digest], {Expected.CITED_FILE})
        for ref in car.evidence_refs
    ]
    record = digest(data)
    files.append(wanted_file(car.run.id, record, RECORD_FILE_NAME, {len(data)}, {Expected.GIVEN_RECORD}))
    return FetchInput(checked(files), (), record, None, None, record_folder=evidence_root(path, car.unit))


def _held_run(run: RunResult) -> tuple[FetchedRun, RunClosePredicate]:
    """What the run statement of ``run`` says, and its predicate.

    Raise ``IntegrityError`` when the run does not hold."""
    if run.statement is None or run.signer is None or run.refusal is not None or run.problems:
        why = run.refusal[1] if run.refusal is not None else "; ".join(p.problem for p in run.problems)
        if run.refusal is not None and run.refusal[0] == KEY_NOT_TRUSTED:
            refusal = IntegrityError(f"Run folder {run.folder} of the audit package: nothing was fetched.")
            refusal.next_steps = (why,)
            raise refusal
        raise IntegrityError(
            f"Run folder {run.folder} of the audit package failed its checks, so nothing was fetched: "
            f"{why or 'it has no run statement that verifies'}"
        )
    undecided = [unit.folder for unit in run.units if unit.state == "could_not_decide"]
    failed = [unit.folder for unit in run.units if unit.state in FAILED_STATES]
    if failed:
        records = "a record that does not verify" if len(failed) == 1 else "records that do not verify"
        units = "unit" if len(failed) == 1 else "units"
        raise IntegrityError(
            f"Run folder {run.folder} of the audit package has {records} ({units} {', '.join(failed)}), so nothing "
            "was fetched. Run `iltero audit package` on the package to see why."
        )
    if undecided:
        records = "a record that could not be decided" if len(undecided) == 1 else "records that could not be decided"
        units = "unit" if len(undecided) == 1 else "units"
        raise IntegrityError(
            f"Run folder {run.folder} of the audit package has {records} ({units} {', '.join(undecided)}), so "
            "nothing was fetched. Run `iltero audit package` on the package to see what was not given."
        )
    predicate = run.statement.statement.predicate
    return FetchedRun(run.folder, run.statement.digest, run.signer, predicate.kept_file_storage), predicate


def _run_files(run: RunResult, predicate: RunClosePredicate) -> list[WantedFile]:
    cars = [unit.reading.car for unit in run.units if unit.reading.car is not None]
    sizes = _sizes(cars)
    expected = expected_files(cars, predicate)
    return [
        wanted_file(
            run.folder,
            held,
            path,
            () if path == RECORD_FILE_NAME else sizes.get(held, ()),
            expected[held, path],
        )
        for held, path in run.store_files
    ]


def from_package(
    path: Path,
    signing_keys_source: SigningKeysSource,
    *,
    unsigned: bool,
    scratch_dir: Path | None,
    allow_scratch_in_working_tree: bool,
) -> FetchInput:
    """The files the runs of the audit package at ``path`` are expected to hold.

    The package is read and each run checked as ``audit package`` does without ``--cited-files``. A refused archive
    raises ``AuditPackageRefusedError``. A run that does not hold, or a record that fails, raises ``IntegrityError``.
    """
    signing_keys_source.required_file()
    resolved = resolve_scratch_dir(
        scratch_dir,
        IlteroSettings().scratch_dir,
        workspace=Path.cwd(),
        allow_scratch_in_working_tree=allow_scratch_in_working_tree,
    )
    with scratch_run(resolved, SCRATCH_LABEL) as scratch:
        unpacked = unpack_audit_package(path, scratch, signing_keys_source, unsigned=unsigned)
        runs = check_runs(unpacked, signing_keys_source, None)
    read = unpacked.package
    signer = signer_of(read.verified.key, signing_keys_source) if read.signed else None
    files: list[WantedFile] = []
    held: list[FetchedRun] = []
    signed_at = [read.predicate.issued_at] if read.signed else []
    for run in runs:
        fetched, predicate = _held_run(run)
        held.append(fetched)
        files.extend(_run_files(run, predicate))
        if not read.signed:
            signed_at.append(statement_signed_at(predicate))
    return FetchInput(checked(files), tuple(held), read.digest, read.signed, signer, tuple(signed_at))
