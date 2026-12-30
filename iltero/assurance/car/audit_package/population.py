"""Whether the runs of an audit package are the runs the server listed for its period.

The package may hold the run list of each month of its period under ``run-lists/``, and the reader may give run lists
beside it. The contract compares the runs of the package with those lists, both ways, and says which months it could
not compare.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from iltero_schemas.audit_package import packaged_runs, run_list_files
from iltero_schemas.run_list import (
    MAX_RUN_LIST_STATEMENT_BYTES,
    PackagePopulation,
    RunListError,
    VerifiedRunList,
    package_population,
)

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.audit_package.read import UnpackedPackage
from iltero.assurance.car.audit_package.runs import RunResult
from iltero.assurance.car.audit_package.scratch_paths import hidden
from iltero.assurance.car.run_list.check import is_failed
from iltero.assurance.car.run_list.read import (
    FILE_NOT_READ,
    ReadRunList,
    RunListRefusal,
    read_run_list_file,
    verify_run_list_bytes,
)
from iltero.core.exceptions import EvaluatorError, InvalidInputError
from iltero.core.exit_codes import ExitCode, highest
from iltero.core.fs import read_capped


@dataclass(frozen=True)
class PopulationResult:
    """What comparing the package's runs with run lists found: the run lists the package holds and the ones given, and
    the contract's findings."""

    packaged: tuple[ReadRunList, ...]
    given: tuple[ReadRunList, ...]
    population: PackagePopulation

    def failed(self, read: ReadRunList) -> bool:
        """Whether a run list is refused. One the package holds is refused whenever it does not verify, even when its
        key is revoked. One given beside the package is not, when a verified run list names it as the one it
        replaces."""
        if any(read is held for held in self.packaged):
            return read.refusal is not None
        return is_failed(read, (*self.packaged, *self.given))

    @property
    def exit_code(self) -> ExitCode:
        """The code of a given run list that is refused, else 9 for a problem found (a refused run list the package
        holds is one), else 6 when a month was not compared, else 0."""
        codes = [ExitCode.OK]
        codes += [read.refusal.code for read in self.given if read.refusal is not None and self.failed(read)]
        if any(read.refusal is not None for read in self.packaged):
            codes.append(ExitCode.INTEGRITY_FAILED)
        if self.population.problems:
            codes.append(ExitCode.INTEGRITY_FAILED)
        if self.population.months_not_checked:
            codes.append(ExitCode.COVERAGE_GAP)
        return highest(codes)


def _read_packaged(unpacked: UnpackedPackage, signing_keys_source: SigningKeysSource) -> tuple[ReadRunList, ...]:
    """Each run list file the package lists, verified or refused."""
    reads = []
    for file in run_list_files(unpacked.package):
        try:
            data = read_capped(unpacked.folder / file.name, MAX_RUN_LIST_STATEMENT_BYTES)
        except InvalidInputError as exc:
            refusal = RunListRefusal(FILE_NOT_READ, hidden(exc.message, unpacked.folder), ExitCode.INVALID_INPUT)
            reads.append(ReadRunList(file.name, refusal=refusal))
            continue
        reads.append(verify_run_list_bytes(data, file.name, signing_keys_source))
    return tuple(reads)


def _as_read_by_the_contract(read: ReadRunList) -> VerifiedRunList | RunListError:
    if read.verified is not None:
        return read.verified
    if read.refusal is None:
        raise EvaluatorError("a run list that is not verified has no refusal")
    return RunListError(read.refusal.reason, read.refusal.message)


def check_population(
    unpacked: UnpackedPackage,
    runs: Sequence[RunResult],
    given_files: Sequence[Path],
    signing_keys_source: SigningKeysSource,
) -> PopulationResult:
    """Compare the runs of the package, whose run folders were checked as ``runs``, with the run lists it holds and
    the run lists in ``given_files``."""
    packaged = _read_packaged(unpacked, signing_keys_source)
    given = tuple(read_run_list_file(path, signing_keys_source) for path in given_files)
    packaged_lists = {read.shown_as: _as_read_by_the_contract(read) for read in packaged}
    statements = {run.folder: run.statement for run in runs if run.statement is not None}
    population = package_population(
        unpacked.package,
        packaged_runs(unpacked.package),
        statements,
        packaged_lists,
        [read.verified for read in given if read.verified is not None],
        [read.compared for read in (*given, *packaged) if read.compared is not None],
    )
    return PopulationResult(packaged, given, population)
