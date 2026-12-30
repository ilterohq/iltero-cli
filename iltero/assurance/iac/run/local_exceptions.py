"""A project's own exceptions, and which one a scanner's suppressed result rests on.

A scanner's check can be turned off in the scanned source, for example by a
comment. The stage then records that result as not evaluated
(``suppressed_in_source``). A project may keep a file of its own exceptions,
each one saying that an assertion is excused for an environment and some
resources, between two times, and who approved it. When such an exception
covers a suppressed result, the record names it beside the result. The
verdict does not change: an exception explains a gap, it never fills it.

The contract reads the file and decides which exception covers a result
(``iltero_schemas.models.iac.local_exceptions``). The stage and every reader of
the record call the same functions, so they always agree.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from iltero_schemas.ast.document import MAX_DOCUMENT_BYTES, DocumentError
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.exception_terms import (
    NotInForceReason,
    exception_in_force,
    exceptions_about,
    why_not_in_force,
)
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.iac.local_exceptions import (
    LocalExceptionRef,
    LocalExceptions,
    LocalExceptionsUsed,
    read_local_exceptions,
)
from iltero_schemas.models.iac.resource_exceptions import resource_scope_key
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.artifacts.writer import refuse_hidden_in_kept_file
from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.iac.run.project_files import project_file
from iltero.assurance.run.stage import StageFiles
from iltero.core.console import print_warning
from iltero.core.exceptions import InvalidInputError, contract_problems
from iltero.core.fs import ensure_output_dir, read_capped

# The name a plan stage keeps its byte copy of the exceptions file under. The file's own suffix follows.
KEPT_NAME = "local-exceptions"
# How the register names the copy's kind of content: the file is kept as it was given, JSON or YAML.
MEDIA_TYPES = {".json": "application/json", ".yaml": "application/yaml", ".yml": "application/yaml"}
# How a record names a file in the project folder.
# Why an exception about a result's assertion and resource does not cover it in this run, in words.
WHY_NOT_COVERED: dict[NotInForceReason, str] = {
    "for_another_environment": "it is for another environment",
    "run_names_no_environment": "this run names no environment",
    "not_yet_in_force": "it is not in force yet",
    "expired": "it has expired",
}


@dataclass(frozen=True)
class ProjectExceptions:
    """The project's exceptions file, read and checked once, the bytes it was read from, and where it is."""

    document: LocalExceptions
    path: Path
    # Where the file is in the project folder, as a record names it.
    file_path: str
    data: bytes

    @property
    def file_digest(self) -> str:
        """The digest of the file's bytes, which every reference to one of its exceptions names."""
        return digest(self.data)


def project_exceptions(path: Path, policy: RedactionPolicy, project: Path) -> ProjectExceptions:
    """Read the project's exceptions from ``path``, a file in the folder ``project``. A file the contract refuses is
    an input error.

    The record names the file by its path in the project, so a reader can find it at the record's commit. The record
    keeps the file byte for byte, comments and all, so a file whose text the redaction policy would hide any part of
    is refused, rather than kept with that text in it.
    """
    resolved, file_path = project_file(path, project, "exceptions file")
    data = read_capped(resolved, MAX_DOCUMENT_BYTES)
    try:
        document = read_local_exceptions(data, file_path)
    except (DocumentError, ValueError, RecursionError) as exc:
        problems = contract_problems(exc, show_document_keys=True) if isinstance(exc, ValueError) else str(exc)
        raise InvalidInputError(
            f"{path}: This is not an exceptions file the CLI can apply: {problems.rstrip('.')}."
        ) from exc
    # The policy's path rules apply to the document, and its value rules to the whole text, comments included.
    refuse_hidden_in_kept_file(document.model_dump(mode="json", by_alias=True), policy, path)
    refuse_hidden_in_kept_file(data.decode("utf-8"), policy, path)
    return ProjectExceptions(document, path, file_path, data)


@dataclass(frozen=True)
class KeptExceptions:
    """The stage's byte copy of the project's exceptions file: its register line, and what the record says of it."""

    entry: EvidenceEntry
    used: LocalExceptionsUsed


def keep_exceptions(files: StageFiles, exceptions: ProjectExceptions) -> KeptExceptions:
    """Keep a byte copy of the file, so the digest every reference names resolves to it."""
    # The contract reads the copy by the suffix of the path the record names, so the copy keeps that suffix.
    suffix = PurePosixPath(exceptions.file_path).suffix
    path = ensure_output_dir(files.layout.stage_dir(files.stage)) / f"{KEPT_NAME}{suffix}"
    ref_id = f"{files.stage.value}/{KEPT_NAME}{suffix}"
    entry = files.keep_given(path, exceptions.data, MEDIA_TYPES[suffix], ref_id)
    # The register names the file the record names: the one the given path resolves to.
    name = PurePosixPath(exceptions.file_path).name
    entry = dataclasses.replace(entry, source={"name": name, "digest": exceptions.file_digest})
    used = LocalExceptionsUsed(file_path=exceptions.file_path, digest=exceptions.file_digest, copy_path=entry.path)
    return KeptExceptions(entry, used)


@dataclass
class ExceptionMatcher:
    """Finds the exception a suppressed result rests on, in a run's environment, at the stage's reference time."""

    exceptions: ProjectExceptions
    # The run's environment. An exception names one, so a run with none matches no exception.
    environment: str | None
    # The stage's reference time, so a reader working it out again gets the same answer as the stage.
    at: str
    # The identity scheme that names a resource by its plan address, for the IaC tool that wrote the plan.
    subject_scheme: str
    # The assertions and resources already named as not covered in this run, so each warning is printed once.
    _warned: set[tuple[str, str]] = field(default_factory=set, init=False)

    def exception_for(self, assertion_id: str, subject: dict[str, Any]) -> LocalExceptionRef | None:
        """The exception the contract finds for ``subject``, as a record names it, or None.

        When none covers the result but an exception is about its assertion and resource, the CLI says once why not,
        so the project can see why the result stays unexplained.
        """
        named = next((each for each in subject["identities"] if each["scheme"] == self.subject_scheme), None)
        if named is None:
            return None
        identity = Identity.model_validate(named)
        grants = self.exceptions.document.spec.exceptions
        keys = [resource_scope_key(identity)]
        found = exception_in_force(grants, assertion_id, keys, self.environment, self.at)
        if found is not None:
            return LocalExceptionRef(id=found.id, file_digest=self.exceptions.file_digest)
        about = exceptions_about(grants, assertion_id, keys)
        # Nothing about the result's assertion and resource came close, so there is nothing to explain.
        reason = why_not_in_force(about, self.environment, self.at) if about else None
        key = (assertion_id, identity.value)
        if reason is not None and key not in self._warned:
            self._warned.add(key)
            print_warning(
                f"The project's exceptions cover {assertion_id} for {identity.value}, but not in this run: "
                f"{WHY_NOT_COVERED[reason]}. The result stays not evaluated, with no exception named."
            )
        return None
