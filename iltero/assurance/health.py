"""What ``iltero doctor`` reports: the evaluator, the platform and the paths, as facts.

Every value is observed, not assumed: the binary is digested against the
pin and then asked for its version, which must equal the pinned one; ``git``
is located the way attribution locates it; the hardening level is the one
this platform gets. Nothing here changes the machine.
"""

from __future__ import annotations

import platform
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from iltero_schemas.opa import EVALUATOR_MEMORY_BYTES, EVALUATOR_MEMORY_MIN_BYTES, OPA_RELEASE_PIN

from iltero.assurance.contract import contract_identity
from iltero.assurance.evaluation.evaluator import host_memory_limit_problem
from iltero.assurance.evaluation.opa_binary import (
    OpaBinary,
    host_platform,
    pinned_binary,
    reported_version,
    resolve_opa,
)
from iltero.core.exceptions import EvaluatorError, IlteroError
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import default_scratch_dir, platform_hardening
from iltero.core.process_isolation import isolation_available
from iltero.core.subprocess import (
    MEMORY_LIMIT_KIND,
    effective_memory_limit,
    locate,
    memory_limit_enforceable,
    refuse_untrusted_programs,
)
from iltero.version import __version__

_LEGACY_ENV_FILE = ".env"


@dataclass(frozen=True)
class MemoryLimit:
    enforceable: bool
    kind: str


@dataclass(frozen=True)
class EvaluatorHealth:
    engine: str
    pinned_version: str
    pinned_release: str
    platform: str | None
    pinned_sha256: str | None
    source: str | None
    path: str | None
    sha256: str | None
    verified: bool
    reported_version: str | None
    version_matches: bool
    problem: str | None
    problem_code: int | None
    memory_limit: MemoryLimit


@dataclass(frozen=True)
class SchemasHealth:
    """The installed ``iltero-schemas``, or why it cannot be named."""

    version: str | None
    install: Literal["wheel", "editable"] | None
    digest: str | None
    problem: str | None
    problem_code: int | None


@dataclass(frozen=True)
class Health:
    cli_version: str
    schemas: SchemasHealth
    python: str
    system: str
    machine: str
    filesystem_hardening: str
    program_isolation: bool
    scratch_dir: str
    refuse_untrusted_programs: bool
    evaluator: EvaluatorHealth
    git: str | None
    warnings: list[str]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _evaluator(opa_path: Path | None) -> EvaluatorHealth:
    binary: OpaBinary | None = None
    observed: str | None = None
    problem: str | None = None
    code: int | None = None
    host: str | None = None
    pinned: str | None = None
    try:
        host = host_platform()
        pinned = pinned_binary().sha256
        binary = resolve_opa(opa_path)
        if binary is None:
            raise EvaluatorError(
                "The CLI has no OPA (Open Policy Agent) program. Install a platform wheel, or set ILTERO_OPA_PATH to a "
                "copy of the pinned release."
            )
        with tempfile.TemporaryDirectory() as scratch:
            observed = reported_version(binary, scratch=Path(scratch))
        if observed != OPA_RELEASE_PIN.version:
            raise EvaluatorError(
                f"OPA reports version {observed}, but the pinned release is {OPA_RELEASE_PIN.version}."
            )
    except IlteroError as exc:
        problem, code = exc.message, int(exc.code)
    enforceable = memory_limit_enforceable()
    host_limit = effective_memory_limit(EVALUATOR_MEMORY_BYTES)
    if problem is None and host_limit is not None and host_limit < EVALUATOR_MEMORY_MIN_BYTES:
        problem, code = host_memory_limit_problem(host_limit), int(ExitCode.EVALUATOR_ERROR)
    return EvaluatorHealth(
        engine="opa",
        pinned_version=OPA_RELEASE_PIN.version,
        pinned_release=OPA_RELEASE_PIN.release_tag,
        platform=host,
        pinned_sha256=pinned,
        source=binary.source if binary else None,
        path=str(binary.path) if binary else None,
        sha256=binary.sha256 if binary else None,
        verified=binary is not None,
        reported_version=observed,
        version_matches=observed == OPA_RELEASE_PIN.version,
        problem=problem,
        problem_code=code,
        memory_limit=MemoryLimit(enforceable, MEMORY_LIMIT_KIND if enforceable else "none"),
    )


def _schemas() -> SchemasHealth:
    """The contract package as the package itself identifies it; a failure is reported, not raised."""
    try:
        identity = contract_identity()
    except IlteroError as exc:
        return SchemasHealth(None, None, None, exc.message, int(exc.code))
    return SchemasHealth(identity.version, identity.install, identity.digest, None, None)


def _git() -> tuple[str | None, str | None]:
    try:
        found = locate("git")
    except EvaluatorError as exc:
        return None, exc.message
    return (str(found), None) if found else (None, "The CLI cannot find git on the system path.")


def _program_isolation() -> tuple[bool, str | None]:
    """Whether started programs are isolated, and why the CLI could not find out, if it could not."""
    try:
        return isolation_available(), None
    except EvaluatorError as exc:
        return False, exc.message


def collect(*, scratch_dir: Path | None, opa_path: Path | None) -> Health:
    """Gather the report. ``scratch_dir`` is the configured value, if any."""
    warnings: list[str] = []
    contract = _schemas()
    if contract.install == "editable":
        warnings.append("The installed iltero-schemas is an editable install, so it has no digest.")
    git_path, git_problem = _git()
    if git_problem:
        warnings.append(git_problem)
    isolated, isolation_problem = _program_isolation()
    if isolation_problem:
        warnings.append(isolation_problem)
    legacy = default_scratch_dir().parent / _LEGACY_ENV_FILE
    if legacy.exists():
        warnings.append(
            f"{legacy} exists. The CLI does not read it, but it may hold a credential from an older version."
        )
    return Health(
        cli_version=__version__,
        schemas=contract,
        python=platform.python_version(),
        system=platform.system(),
        machine=platform.machine(),
        filesystem_hardening=platform_hardening(),
        program_isolation=isolated,
        scratch_dir=str(scratch_dir or default_scratch_dir()),
        refuse_untrusted_programs=refuse_untrusted_programs(),
        evaluator=_evaluator(opa_path),
        git=git_path,
        warnings=warnings,
    )


def is_ready(health: Health) -> bool:
    """Whether an evaluation could run on this machine right now."""
    evaluator = health.evaluator
    return (
        evaluator.verified
        and evaluator.version_matches
        and evaluator.problem is None
        and health.git is not None
        and health.schemas.problem is None
    )


def not_ready_reasons(health: Health) -> list[str]:
    """Why an evaluation could not run on this machine, one sentence each. Empty when it is ready."""
    evaluator = health.evaluator
    reasons = [problem for problem in (evaluator.problem, health.schemas.problem) if problem]
    if evaluator.problem is None and not evaluator.verified:
        reasons.append("The CLI could not verify the evaluator's digest.")
    if evaluator.problem is None and evaluator.verified and not evaluator.version_matches:
        reasons.append("The evaluator's version is not the pinned version.")
    if health.git is None:
        reasons.append("git was not found, so the CLI cannot name the commit a check runs at.")
    return reasons


def exit_code(health: Health) -> ExitCode:
    """``OK`` when ready; integrity failed when the evaluator or the contract package fails its check; else 4."""
    if is_ready(health):
        return ExitCode.OK
    if ExitCode.INTEGRITY_FAILED in (health.evaluator.problem_code, health.schemas.problem_code):
        return ExitCode.INTEGRITY_FAILED
    return ExitCode.EVALUATOR_ERROR
