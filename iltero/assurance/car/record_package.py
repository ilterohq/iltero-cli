"""The self-contained record package: everything a reader needs, and nothing it must fetch.

A record under ``--out`` refers to files beside it. A record package gathers those
files into one directory that can be copied, archived or handed to an
auditor: the record itself, every file it cites, each assertion as its
author wrote it beside the program made from it, and a manifest naming
every file with its digest.

Two rules keep a record package self-contained in both directions. A path a record
or a manifest names is a relative path of plain names, bounded and never
upwards — the contract enforces that on a record, this module on a manifest.
And a name is resolved level by level from the record package's own directory, with
a link anywhere along the way refused: a component check alone does not
survive a directory that is a link to somewhere else.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.fields import MAX_PATH_COMPONENTS
from iltero_schemas.models.common.member_paths import check_uploaded_paths
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.common.register_order import REGISTER_REPEATS_A_PATH, has_a_repeated_path
from iltero_schemas.models.common.stages import integrity_problems
from iltero_schemas.statement import PackagedRecordError, package_record

from iltero.assurance.adapters._io import load_json
from iltero.assurance.car.attribution import ci_job
from iltero.assurance.car.commit_review import commit_review_line
from iltero.assurance.car.completeness import authorization, completeness, scope, verdict
from iltero.assurance.evaluation.compile import CompiledIndex
from iltero.core.exceptions import IntegrityError, InvalidInputError, contract_problems
from iltero.core.fs import atomic_write_private, ensure_output_dir, is_link, open_ro, read_capped

CAR_FILE = "car.json"
MANIFEST_FILE = "MANIFEST.json"
README_FILE = "README.txt"
ARTIFACTS_DIR = "artifacts"
ASSERTIONS_DIR = "assertions"
BUNDLE_DIR = "bundle"
BUNDLE_MANIFEST = "manifest.json"
# The kinds of the two documents a record package lists its contents in: every file it holds, and the bundles its
# stages ran.
MANIFEST_KIND = "RecordPackageManifest"
BUNDLES_KIND = "RecordPackageBundles"
# A file in a record package is named by its digest, or by an assertion's id and version; both are bounded.
_COMPONENT = re.compile(r"[A-Za-z0-9._@-]{1,255}")
# Names that are a directory rather than a file, whatever the pattern allows.
_NOT_A_COMPONENT = frozenset({".", ".."})
# A record package holds a record and its evidence. The caps stop a hostile one from being read whole:
# one member, the whole bundle, and how many members it may hold.
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
# The most the files a pipeline gives may hold together: the evidence one record may cite, less room for the record's
# own files (its inputs, rules and events).
MAX_GIVEN_BYTES = MAX_TOTAL_BYTES - 64 * 1024 * 1024
MAX_MEMBERS = 10_000
# The path fields a package's manifest may name: one per file, and a few more per stage, well within twice the files.
MAX_PATH_FIELDS = 2 * MAX_MEMBERS
README = """\
This folder holds an Iltero Change Assurance Record and the evidence it cites.
The record says what was checked for one change, against which inputs, and
with which result. A digest is a fingerprint of a file's content.

  car.json         The record.
  MANIFEST.json    The digest of each other file in this folder, and each path
                   the record used before it was packaged.
  assertions/      Each assertion (a rule) as its author wrote it, with the
                   program made from it. It also holds the index of each
                   stage, compiled.json, which lists them.
  artifacts/       Every other file the record cites, named by its digest.
  bundle/          Which programs were loaded together, and the digest of that
                   set.

To check this folder, run this command inside it with the Iltero CLI:

  iltero record verify .

The record does not show that its inputs were the real plan, state or image.
`iltero record verify` does not run the checks again.
`iltero record replay .` does, where it can.

The record states technical and process assurance facts about one change. It
never establishes compliance with a framework.

car.json names each file where this folder keeps it. MANIFEST.json keeps the
earlier paths. Putting those paths back gives the record as it was written.
`iltero record verify` prints the digest of that record. A run statement is a
signed document about a run. If a run statement lists this record, it names the
same digest. Check it with `--statement <file>` and
`--signing-keys-file <file>`.

Nothing in this folder is signed. When the check passes, these files are the
ones the record names. Anyone who can edit this folder can also compute new
digests. The digests therefore do not show who produced the files.

What the record says:
"""


@dataclass(frozen=True)
class WrittenPackage:
    """Where a record package was written and what it holds."""

    directory: Path
    files: dict[str, str]

    @property
    def car_file(self) -> Path:
        return self.directory / CAR_FILE


@dataclass(frozen=True)
class LoadedPackage:
    """A record package read back: the record, the manifest, and the directory they were read from."""

    directory: Path
    car: CAR
    document: dict[str, Any]
    manifest: dict[str, str]
    # The path each path field of the record held before packaging, by its JSON Pointer. Only a digest is worked out
    # from them: no file is ever read at one of these paths.
    unpackaged_paths: dict[str, str]


def member_path(name: str) -> str:
    """A path a record package may name: one or two plain, bounded components, never upwards."""
    parts = name.split("/")
    if not 1 <= len(parts) <= MAX_PATH_COMPONENTS:
        raise InvalidInputError(f"{name!r}: A record package may not name this path.")
    if any(part in _NOT_A_COMPONENT or not _COMPONENT.fullmatch(part) for part in parts):
        raise InvalidInputError(f"{name!r}: A record package may not name this path.")
    return name


def resolve_member(root: Path, name: str) -> Path:
    """The file ``name`` names under ``root``; a link anywhere along the way is refused.

    ``open_ro`` refuses a link at the final component only, so a directory
    that is a link would otherwise carry a valid-looking name outside the
    bundle.
    """
    member_path(name)
    current = root
    for part in name.split("/"):
        current = current / part
        try:
            if is_link(current.lstat()):
                raise InvalidInputError(f"{name}: {part} is a link. A record package holds no links.")
        except OSError:
            # A part that is missing, or a folder on the way that is a file, holds no link. Opening the member then
            # fails with a problem that names the file.
            break
    return root.joinpath(name)


def refuse_what_no_stage_reads(name: str, data: bytes) -> None:
    """Refuse a file about to be kept as ``name`` that is larger than a later stage or a reader of the record reads."""
    if len(data) > MAX_MEMBER_BYTES:
        raise InvalidInputError(
            f"{name} would take {len(data)} bytes, and a later stage reads at most {MAX_MEMBER_BYTES}. "
            "Split the change into smaller ones."
        )


def read_member(root: Path, name: str, *, max_bytes: int = MAX_MEMBER_BYTES) -> bytes:
    """The bytes of one member; a member larger than the cap is an input error, never a truncated read."""
    return read_capped(resolve_member(root, name), max_bytes)


def read_member_up_to(root: Path, name: str, most: int) -> bytes:
    """At most ``most`` bytes of one member. A longer member is cut there, so a caller that asks for one byte more
    than it expects can tell that the member is longer, without holding the rest."""
    with open_ro(resolve_member(root, name)) as handle:
        return handle.read(most)


def _car_of(document: dict[str, Any], what: str, context: dict[str, bool]) -> CAR:
    try:
        return CAR.model_validate(document, context=context)
    except ValueError as exc:
        raise InvalidInputError(
            f"{what}: This version of the CLI cannot read this record. {contract_problems(exc).rstrip('.')}."
        ) from None


def _validated(path: Path, context: dict[str, bool]) -> tuple[CAR, dict[str, Any]]:
    document = load_json(path, max_bytes=MAX_MEMBER_BYTES, required_keys=("apiVersion",), markers_allowed=True).document
    return _car_of(document, str(path), context), document


def check_written_paths(path: Path, car: CAR) -> None:
    """Refuse the record at ``path`` unless each path it cites lies in a folder inside its own unit's folder, as in a
    record a check wrote. A record taken from a record package cites the package's paths instead."""
    try:
        check_uploaded_paths(car)
    except ValueError as exc:
        raise InvalidInputError(
            f"{path}: A check did not write this record, so it cannot be used here. You cannot pack, upload, store or "
            f"add to a record taken from a record package. {str(exc).rstrip('.')}."
        ) from None


def refuse_a_repeated_path(path: Path, car: CAR) -> None:
    """Refuse a record as a check wrote it whose register lists one path twice. A record taken from a record package
    cites the package's paths, and may list one path twice."""
    try:
        check_uploaded_paths(car)
    except ValueError:
        # The exemption follows the shape of the paths, so a record cannot claim it by editing a field. It is safe
        # because the contract's rule that one path names one file (one digest, size and type) holds for every record.
        return
    if has_a_repeated_path(ref.path for ref in car.evidence_refs):
        raise InvalidInputError(f"{path}: {REGISTER_REPEATS_A_PATH}")


def written_paths_problem(car: CAR) -> str | None:
    """Why the paths the record cites fail the contract's integrity checks, or ``None`` when they hold. Each path must
    lie in a folder inside its own unit's folder, and none may be listed twice."""
    try:
        check_uploaded_paths(car)
    except ValueError as exc:
        return str(exc)
    return REGISTER_REPEATS_A_PATH if has_a_repeated_path(ref.path for ref in car.evidence_refs) else None


def read_record(path: Path) -> tuple[CAR, dict[str, Any]]:
    """The record at ``path``, as the CLI wrote it, validated against the contract; both the model and the document it
    came from. Each path it cites must lie in a folder inside its own unit's folder, as in a record before packaging.

    A record whose values do not recompute (an edited change digest, say) is an integrity failure, as ``verify``
    reports it, not a record this version cannot read.
    """
    car, document = _validated(path, {SKIP_INTEGRITY_CHECKS: True})
    check_written_paths(path, car)
    refuse_a_repeated_path(path, car)
    problems = integrity_problems(car)
    if problems:
        where, problem = problems[0]
        raise IntegrityError(f"{path}: The record fails its integrity checks: {where} {problem.rstrip('.')}.")
    return car, document


def read_record_to_verify(path: Path) -> tuple[CAR, dict[str, Any]]:
    """The record at ``path``, read without acting on its integrity problems: the caller must.

    ``read_record`` refuses at the first integrity problem. ``verify`` reads
    with this one instead, so it can report every problem as an integrity
    failure. It checks them with the record's kept files (``kept_file_problems``) before trusting any value.
    """
    return _validated(path, {SKIP_INTEGRITY_CHECKS: True})


def _write(path: Path, data: bytes) -> None:
    ensure_output_dir(path.parent)
    atomic_write_private(path, data, durable=True)


def _assertion_names(source_root: Path, car: CAR) -> dict[str, str]:
    """Every assertion file the record's stages index, by the name a record package keeps it under."""
    names: dict[str, str] = {}
    for stage in car.stages.values():
        index = read_member(source_root, stage.assertions.index)
        if digest(index) != stage.assertions.digest:
            raise IntegrityError(
                f"{stage.assertions.index}: The file does not match the digest the record names for it."
            )
        document = load_json(resolve_member(source_root, stage.assertions.index), max_bytes=MAX_MEMBER_BYTES).document
        try:
            entries = CompiledIndex.model_validate(document)
        except ValueError:
            raise InvalidInputError(
                f"{stage.assertions.index}: This is not an assertion index this version can read."
            ) from None
        index_name = member_path(stage.assertions.index.rsplit("/", 1)[-1])
        # Every stage writes an index under the same file name. So the evidence list names each index
        # after its stage, and the record package keeps each one in its stage's own folder.
        name = f"{stage.stage.value}/{index_name}"
        names[name] = f"{ASSERTIONS_DIR}/{name}"
        for entry in entries.assertions:
            for file in (entry.document_file, entry.module_file, entry.ast_file):
                if file is None:
                    continue
                name = member_path(file)
                if name in names:
                    # Each rule belongs to one stage and has its own files, so no file is named twice.
                    raise IntegrityError(f"{name}: The record's indexes name this assertion file more than once.")
                names[name] = f"{ASSERTIONS_DIR}/{name}"
    return names


def _package_path(ref: EvidenceRef, assertions: dict[str, str], suffixed: frozenset[str]) -> str:
    """Where a cited file goes in the package: under its own name when it is an assertion file, else by digest.

    A file read by its suffix, such as the project's exceptions file, keeps that suffix after its digest.
    """
    by_digest = member_path(ref.digest.replace("sha256:", "sha256-", 1))
    suffix = PurePosixPath(ref.path).suffix if ref.path in suffixed else ""
    return assertions.get(ref.ref_id, f"{ARTIFACTS_DIR}/{by_digest}{suffix}")


def _read_by_suffix(car: CAR) -> frozenset[str]:
    """The cited files a reader reads by their suffix: each stage's copy of the project's exceptions file."""
    return frozenset(
        record.scanners.local_exceptions.copy_path
        for record in car.stages.values()
        if record.scanners is not None and record.scanners.local_exceptions is not None
    )


def _readme(car: CAR) -> str:
    """The fixed guide, and what the record says about its scope, for a reader who never runs ``verify``."""
    return (
        f"{README}\n"
        f"Completeness:   {completeness(car)}\n"
        f"Verdict:        {verdict(car)}\n"
        f"Scope:          {scope(car)}\n"
        f"Authorization:  {authorization(car)}\n"
        f"Commit review:  {commit_review_line(car)}\n"
        f"CI job:         {ci_job(car)}\n"
    )


def write_record_package(car: CAR, *, source_root: Path, dest: Path) -> WrittenPackage:
    """Write the record package of ``car`` — whose evidence sits under ``source_root`` — into ``dest``.

    The contract rewrites every path field of the record to where the package keeps its file (``package_record``).
    The manifest keeps the path each field held before, so a reader can recompute the record as it was written.
    """
    directory = ensure_output_dir(dest)
    assertions = _assertion_names(source_root, car)
    suffixed = _read_by_suffix(car)
    files: dict[str, str] = {}
    moved: dict[str, str] = {}
    for ref in car.evidence_refs:
        data = read_member(source_root, ref.path)
        if digest(data) != ref.digest:
            raise IntegrityError(f"{ref.path}: The file does not match the digest the record names for it.")
        name = _package_path(ref, assertions, suffixed)
        _write(directory / name, data)
        files[name] = ref.digest
        moved[ref.path] = name
    try:
        packaged = package_record(car, moved)
    except PackagedRecordError as exc:
        raise IntegrityError(f"The record cannot be packaged: {str(exc).rstrip('.')}.") from None
    loaded = {
        stage.value: None if record.execution.bundle is None else record.execution.bundle.model_dump(mode="json")
        for stage, record in car.stages.items()
    }
    bundle_manifest = canonical_bytes({"apiVersion": API_VERSION, "kind": BUNDLES_KIND, "bundles": loaded})
    _write(directory / BUNDLE_DIR / BUNDLE_MANIFEST, bundle_manifest)
    files[f"{BUNDLE_DIR}/{BUNDLE_MANIFEST}"] = digest(bundle_manifest)
    readme = _readme(car).encode("utf-8")
    _write(directory / README_FILE, readme)
    files[README_FILE] = digest(readme)
    bundled = canonical_bytes(packaged.record.model_dump(mode="json", by_alias=True))
    _write(directory / CAR_FILE, bundled)
    files[CAR_FILE] = digest(bundled)
    manifest = canonical_bytes(
        {
            "apiVersion": API_VERSION,
            "kind": MANIFEST_KIND,
            "car": digest(bundled),
            "files": dict(sorted(files.items())),
            "unpackaged_paths": dict(sorted(packaged.unpackaged_paths.items())),
        }
    )
    _write(directory / MANIFEST_FILE, manifest)
    return WrittenPackage(directory, dict(sorted(files.items())))


def read_record_package(directory: Path) -> LoadedPackage:
    """Read a record package's record and manifest for ``verify``; neither is trusted further than its own shape."""
    path = resolve_member(directory, MANIFEST_FILE)
    required = ("apiVersion", "kind", "files", "unpackaged_paths")
    manifest = load_json(path, max_bytes=MAX_MEMBER_BYTES, required_keys=required).document
    named = (manifest["apiVersion"], manifest["kind"])
    unpackaged = manifest["unpackaged_paths"]
    if named != (API_VERSION, MANIFEST_KIND) or not isinstance(manifest["files"], dict) or not _strings(unpackaged):
        raise InvalidInputError(f"{path}: This is not a record package manifest of this version.")
    if len(manifest["files"]) > MAX_MEMBERS:
        raise InvalidInputError(f"{path}: The manifest names more than {MAX_MEMBERS} files.")
    if len(unpackaged) > MAX_PATH_FIELDS:
        raise InvalidInputError(f"{path}: The manifest names more than {MAX_PATH_FIELDS} paths before packaging.")
    files = {member_path(str(name)): str(value) for name, value in manifest["files"].items()}
    car, document = read_record_to_verify(resolve_member(directory, CAR_FILE))
    return LoadedPackage(directory, car, document, files, dict(unpackaged))


def _strings(value: Any) -> bool:
    """Whether ``value`` maps strings to strings, as a manifest's paths before packaging do."""
    return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())


def record_package_name(car: CAR) -> str:
    """``car-<uuid>``: the directory name a record's bundle is written under."""
    return f"car-{member_path(car.metadata.uuid)}"
