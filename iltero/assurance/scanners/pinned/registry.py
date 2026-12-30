"""Every scanner the CLI runs itself, by the contract's name for it, each installed from the scanner pin.

Every signed program the pin holds is registered, once this build has its settings: a scanner whose settings module
exists appears when the pin gains its release. Adding a signed program means writing the module that states its
settings and adding it to ``SIGNED_PROGRAM_SETTINGS``.
"""

from __future__ import annotations

from importlib import resources
from typing import Final

from iltero_schemas.scanners import SCANNER_PIN, PythonPackageLock, SignedProgramRelease

from iltero.assurance.scanners.pinned.checkov import PinnedCheckov
from iltero.assurance.scanners.pinned.grype import GRYPE
from iltero.assurance.scanners.pinned.scanner import PinnedScanner
from iltero.assurance.scanners.pinned.signed_program import PinnedSignedProgram, ProgramSettings
from iltero.assurance.scanners.pinned.trivy import TRIVY
from iltero.core.exceptions import EvaluatorError
from iltero.core.subprocess import THIS_INTERPRETER


def contract_lock_text(lock: PythonPackageLock) -> bytes:
    """The bytes of a hash lock, as the contract ships it beside the scanner pin."""
    return resources.files("iltero_schemas.scanners.common").joinpath(lock.file).read_bytes()


# What each scanner shipped as one signed program states of itself, by its name.
SIGNED_PROGRAM_SETTINGS: Final[dict[str, ProgramSettings]] = {"grype": GRYPE, "trivy": TRIVY}


def _signed_program(tool: str, release: SignedProgramRelease) -> PinnedSignedProgram:
    """The pinned signed program ``tool``. A program the pin holds and this build has no settings for stops the CLI
    (exit 4), so the CLI never runs it without knowing its run files and exit codes."""
    settings = SIGNED_PROGRAM_SETTINGS.get(tool)
    if settings is None:
        raise EvaluatorError(f"The scanner pin holds {tool}, which this version of the CLI cannot run.")
    return PinnedSignedProgram(tool, release, settings)


_SCANNERS: tuple[PinnedScanner, ...] = (
    PinnedCheckov(SCANNER_PIN.python_packages["checkov"], contract_lock_text, THIS_INTERPRETER),
    *(_signed_program(tool, release) for tool, release in sorted(SCANNER_PIN.programs.items())),
)
PINNED_SCANNERS: Final[dict[str, PinnedScanner]] = {scanner.tool: scanner for scanner in _SCANNERS}


def pinned_scanner(tool: str) -> PinnedScanner:
    """The pinned scanner ``tool``. A scanner the CLI does not run itself cannot be required of it."""
    scanner = PINNED_SCANNERS.get(tool)
    if scanner is None:
        raise EvaluatorError(f"The CLI does not run {tool} itself. It runs only {', '.join(sorted(PINNED_SCANNERS))}.")
    return scanner
