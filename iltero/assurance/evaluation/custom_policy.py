"""Read a directory of hand-written policy: the manifest, and the code behind each entry.

The assertion language covers what most rules need. A rule that needs more
is written as a **custom policy source** — a directory of ``.rego`` files
with a manifest saying which assertion each one decides. This module reads
that directory and hands back, for every entry, the same thing a compiled
assertion hands back: a module the evaluator can load and the digests a
record names it by.

Everything here is read under the guards every input is read under: no
links, a size cap per file and for the source as a whole, plain file names
that cannot leave the directory, and a bounded count. The manifest is
checked by the shared contract before a single file is opened.

One rule is this module's own, and it exists so the bundle stays scoped to
the assertions it claims: a policy's file has to declare the package the
assertion's id gives it. That is checked by asking the evaluator to parse
the file and comparing what it read — not by looking for a line that starts
with the right word. A check that approximates a parser is a check that can
disagree with it, and this is the one place in the product where somebody
else's code is taken in.
"""

from __future__ import annotations

import json
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from iltero_schemas.ast import Target
from iltero_schemas.ast.document import DocumentError
from iltero_schemas.ast.nodes import Selector
from iltero_schemas.canonical import canonical_bytes, digest, digest_of
from iltero_schemas.compiler import ENTRYPOINT_RULE, PACKAGE_PREFIX, RegoModule, package_of
from iltero_schemas.models.common.assertion import ResourceTarget, Stage, TargetKind
from iltero_schemas.models.common.assertion import Target as DeclaredTarget
from iltero_schemas.models.common.policy_source import PolicyEntry, PolicySource
from pydantic import ValidationError

from iltero.assurance.documents import parsed_document
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.assurance.evaluation.policy_references import foreign_data_reference
from iltero.core.exceptions import InvalidInputError, contract_problems
from iltero.core.fs import is_link, read_capped
from iltero.core.subprocess import minimal_env, run, sanitize_tool_output

MANIFEST_FILE = "manifest.yaml"
# How this module is told what package a file declares, so it never has to read Rego itself.
PackageReader = Callable[[Path], tuple[str, ...]]
# A manifest is a short document; the cap only stops a wrong file from being read whole.
MAX_MANIFEST_BYTES = 256 * 1024
# One policy file, and every file of one source together. Policy is written by hand and stays small.
MAX_FILE_BYTES = 1024 * 1024
MAX_SOURCE_BYTES = 8 * 1024 * 1024
# What ``opa parse`` prints for the package of a module under the assertions prefix.
PACKAGE_ROOT = ("data", *PACKAGE_PREFIX.split("."))
# Parsing one small file; far longer than it can need.
PARSE_TIMEOUT_SECONDS = 30.0
PARSE_OUTPUT_CAP = 4 * 1024 * 1024
# What a record calls a rule that was written rather than compiled.
CUSTOM_REGO: Literal["custom_rego"] = "custom_rego"


@dataclass(frozen=True)
class CustomPolicy:
    """One hand-written policy: what it decides, the code that decides it, and how it is named."""

    id: str
    version: str
    stage: Stage
    target: Target
    # What the manifest entry says the policy is about, in the contract's document form.
    declared_target: DeclaredTarget
    # What the source calls this policy, for a reader of the index.
    title: str
    # The file it is written in, and its bytes as they were read.
    file: str
    source: bytes
    # The manifest entry in canonical form: what this policy says it is, as a record keeps it.
    declaration: bytes
    module: RegoModule
    # Over the code: what a record cites for a rule nobody can recompile.
    source_digest: str
    # Over the manifest entry: everything the source says this policy is, as written.
    document_digest: str
    # Where the source directory was, as it was given.
    directory: Path

    @property
    def stem(self) -> str:
        """``<id>@<version>``: the file name the code is kept under."""
        return f"{self.id}@{self.version}"

    @property
    def stages(self) -> tuple[Stage, ...]:
        """The one stage a hand-written policy is evaluated at."""
        return (self.stage,)


@dataclass(frozen=True)
class CustomPolicySource:
    """One directory of hand-written policy, read whole."""

    directory: Path
    policies: tuple[CustomPolicy, ...]


def _manifest(directory: Path) -> PolicySource:
    """The manifest, read under the document guards and checked by the contract."""
    path = directory / MANIFEST_FILE
    data = read_capped(path, MAX_MANIFEST_BYTES)
    try:
        document = parsed_document(data.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise InvalidInputError(f"{path}: The file is not UTF-8 text ({exc.reason} at byte {exc.start}).") from None
    except DocumentError as exc:
        raise InvalidInputError(f"{path}: {exc}") from None
    try:
        return PolicySource.model_validate(document)
    except ValidationError as exc:
        raise InvalidInputError(
            f"{path}: This is not a policy source of this version: {contract_problems(exc)}"
        ) from None


def package_reader(binary: OpaBinary, scratch: Path) -> PackageReader:
    """Ask the evaluator what package a file declares; its answer is the only one that counts.

    The same reading refuses a file that reads ``data`` outside its own package, because the evaluator is given
    one file at a time.
    """

    def read(path: Path) -> tuple[str, ...]:
        # The evaluator runs in the scratch folder, where a relative path would name another file.
        completed = run(
            [str(binary.path), "parse", "--format", "json", str(path.absolute())],
            env=minimal_env(home=scratch, tmp=scratch),
            cwd=scratch,
            timeout_seconds=PARSE_TIMEOUT_SECONDS,
            mem_bytes=None,
            max_stdout=PARSE_OUTPUT_CAP,
            max_stderr=PARSE_OUTPUT_CAP,
            expected_sha256=binary.sha256,
        )
        if completed.returncode != 0:
            detail = sanitize_tool_output(completed.stderr)
            raise InvalidInputError(f"{path}: The evaluator cannot read this policy: {detail.strip() or 'no output'}")
        try:
            parsed = json.loads(completed.stdout)
            parts = tuple(str(part["value"]) for part in parsed["package"]["path"])
        except (ValueError, KeyError, TypeError) as exc:
            raise InvalidInputError(f"{path}: The CLI cannot use what the evaluator read in this policy.") from exc
        outside = foreign_data_reference(parsed, parts)
        if outside is not None:
            raise InvalidInputError(
                f"{path}: A hand-written policy may read only its own rules and its input, but this one reads "
                f"{outside}."
            )
        return parts

    return read


def _must_declare_package(read: PackageReader, assertion_id: str, path: Path) -> None:
    """The policy declares the package the assertion's id gives it, as the evaluator reads the file."""
    declared = read(path)
    if declared != (*PACKAGE_ROOT, assertion_id):
        expected = package_of(assertion_id)
        raise InvalidInputError(f"{path}: The file declares another package. Declare 'package {expected}'.")


def policy_target(entry: PolicyEntry) -> Target:
    """What the policy is about, in the one shape choosing subjects reads."""
    declared = entry.target
    if isinstance(declared, ResourceTarget):
        (picked,) = declared.resources
        selector = Selector(
            provider=picked.provider, categories=(), tool=picked.tool, resource_types=tuple(picked.resource_types)
        )
        return Target(TargetKind.RESOURCE, (selector,))
    # A hand-written policy about the change or the deployment names no resources: the contract refuses them.
    return Target(TargetKind(declared.kind), ())


def _policy(entry: PolicyEntry, directory: Path, budget: list[int], read: PackageReader) -> CustomPolicy:
    package = package_of(entry.assertion.id)
    path = directory / entry.file
    source = read_capped(path, MAX_FILE_BYTES)
    budget[0] += len(source)
    if budget[0] > MAX_SOURCE_BYTES:
        raise InvalidInputError(f"{directory}: The policy files hold more than {MAX_SOURCE_BYTES} bytes in total.")
    _must_declare_package(read, entry.assertion.id, path)
    module = RegoModule(
        assertion_id=entry.assertion.id,
        package=package,
        entrypoint=f"data.{package}.{ENTRYPOINT_RULE}",
        source=source,
        digest=digest(source),
    )
    declared = entry.model_dump(mode="json")
    return CustomPolicy(
        id=entry.assertion.id,
        version=entry.assertion.version,
        stage=entry.stage,
        target=policy_target(entry),
        declared_target=entry.target,
        title=entry.title,
        file=entry.file,
        source=source,
        declaration=canonical_bytes(declared),
        module=module,
        source_digest=digest(source),
        document_digest=digest_of(declared),
        directory=directory,
    )


def load_custom_policy(directory: Path, read: PackageReader) -> CustomPolicySource:
    """Read the policy source at ``directory``; every problem names the file and what was wrong with it."""
    try:
        st = directory.lstat()
    except OSError as exc:
        raise InvalidInputError(f"{directory}: {exc.strerror}") from None
    if is_link(st) or not stat.S_ISDIR(st.st_mode):
        raise InvalidInputError(f"{directory}: This is not a folder, or it is a link to one.")
    manifest = _manifest(directory)
    budget = [0]
    return CustomPolicySource(
        directory, tuple(_policy(entry, directory, budget, read) for entry in manifest.spec.policies)
    )
