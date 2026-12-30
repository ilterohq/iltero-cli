"""Verifying an audit package from the file to the result of each run it holds."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final

from iltero_schemas.audit_package import (
    ReadAuditPackage,
    cited_file_store_key,
    given_files_not_cited,
    server_files,
)
from iltero_schemas.models.common.audit_package import PackageFile
from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.audit_package.given_folder import GivenFolder, refuse_overlap
from iltero.assurance.car.audit_package.package_files import OutputsWritten
from iltero.assurance.car.audit_package.period import PackageOutputs, package_outputs
from iltero.assurance.car.audit_package.population import PopulationResult, check_population
from iltero.assurance.car.audit_package.read import SCRATCH_LABEL, unpack_audit_package
from iltero.assurance.car.audit_package.runs import RunResult, check_runs
from iltero.assurance.car.signer import Signer, signer_of
from iltero.core.exit_codes import ExitCode, highest
from iltero.core.fs import resolve_scratch_dir
from iltero.core.scratch import scratch_run
from iltero.core.settings import IlteroSettings

# Why an unsigned package exits 6 (a coverage gap): its list of files is not the server's word, and a month was not
# compared with a run list. The words are the ones the output and the JSON show.
CAUSE_UNSIGNED: Final = "unsigned"
CAUSE_MONTH_NOT_CHECKED: Final = "month_not_checked"


@dataclass(frozen=True)
class PackageResult:
    """What was found of an accepted audit package, signed or unsigned: its statement, who signed it (a signed package
    only), the files the server added (a signed package only), and the result of each run."""

    package: ReadAuditPackage
    signer: Signer | None
    server_files: tuple[PackageFile, ...]
    runs: tuple[RunResult, ...]
    population: PopulationResult
    # The population table and the period report of the package.
    outputs: PackageOutputs
    # When the check was made, taken once: it names the day's folder under ``--out`` and is shown with the result.
    checked_at: datetime
    # The signing keys file the command was given.
    signing_keys_file: SigningKeysFile
    # The folder of cited files given beside the package, or ``None`` when none was given.
    given_folder: Path | None = None
    # The files in that folder that nothing in the package uses, as their paths below it. This never changes the exit
    # code.
    given_files_not_used: tuple[str, ...] = ()
    # How many files the folder holds, how many were read to check a record, and how many are known by their
    # name, because a run's store is expected to hold them, and were not read: the package holds those files, only a run
    # statement names them, or the check of the record that cites them stopped early.
    given_count: int = 0
    given_compared_count: int = 0
    given_not_read_count: int = 0
    # What writing the two documents to ``--out`` did, or ``None`` when no ``--out`` was given.
    written: OutputsWritten | None = None

    @property
    def coverage_gap_causes(self) -> tuple[str, ...]:
        """Why an unsigned package has a coverage gap: it is unsigned, and a month was not compared with a run list.
        A signed package has none of these causes."""
        causes = [] if self.package.signed else [CAUSE_UNSIGNED]
        if not self.package.signed and self.population.population.months_not_checked:
            causes.append(CAUSE_MONTH_NOT_CHECKED)
        return tuple(causes)

    @property
    def exit_code(self) -> ExitCode:
        """The highest code of the population and each run. An unsigned package exits at best 6, whatever was
        checked, because its list of files is not the server's word."""
        codes = [ExitCode.OK, self.population.exit_code, *(run.exit_code for run in self.runs)]
        if not self.package.signed:
            codes.append(ExitCode.COVERAGE_GAP)
        return highest(codes)


def verify_audit_package(
    path: Path,
    signing_keys_source: SigningKeysSource,
    *,
    run_lists: Sequence[Path] = (),
    cited_files: Path | None = None,
    unsigned: bool,
    scratch_dir: Path | None,
    allow_scratch_in_working_tree: bool,
    checked_at: datetime,
) -> PackageResult:
    """Verify the audit package archive at ``path`` against the keys ``signing_keys_source`` gives. With ``unsigned``,
    only an unsigned package is read: no signature of the package is checked, and each run statement and run list is
    still verified against the keys.

    The run files are written to a private folder under the scratch directory, which is removed when this returns or
    fails. ``checked_at`` is the time of the check. ``run_lists`` are run list files given beside the package. A
    refused archive raises ``AuditPackageRefusedError``.
    """
    # A missing or refused signing keys file stops the command before anything is read.
    file = signing_keys_source.required_file()
    resolved = resolve_scratch_dir(
        scratch_dir,
        IlteroSettings().scratch_dir,
        workspace=Path.cwd(),
        allow_scratch_in_working_tree=allow_scratch_in_working_tree,
    )
    given = None
    if cited_files is not None:
        refuse_overlap(cited_files, resolved)
        given = GivenFolder.open(cited_files)
    with scratch_run(resolved, SCRATCH_LABEL) as scratch:
        unpacked = unpack_audit_package(path, scratch, signing_keys_source, unsigned=unsigned)
        runs = check_runs(unpacked, signing_keys_source, given)
        population = check_population(unpacked, runs, run_lists, signing_keys_source)
    package = unpacked.package
    outputs = package_outputs(package, runs, population)
    # Only a signed package has a signing key and files the server added; an unsigned one has neither.
    signer = signer_of(package.verified.key, signing_keys_source) if package.signed else None
    added = tuple(server_files(package.verified)) if package.signed else ()
    if given is None:
        return PackageResult(package, signer, added, runs, population, outputs, checked_at, file)
    files_by_run = {run.folder: run.store_files for run in runs}
    known = {cited_file_store_key(run, digest, path) for run, held in files_by_run.items() for digest, path in held}
    return PackageResult(
        package,
        signer,
        added,
        runs,
        population,
        outputs,
        checked_at,
        file,
        given.folder,
        given_files_not_cited(files_by_run, given.names),
        len(given.names),
        len(given.keys_read),
        len((known & set(given.names)) - given.keys_read),
    )
