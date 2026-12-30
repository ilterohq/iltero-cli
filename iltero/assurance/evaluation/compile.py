"""Bring every rule a run will evaluate to one shape, and write them out.

A rule reaches a run one of two ways. Most are written in the assertion
language and compiled to a module by the shared contract. A few are written
by hand in Rego, as a custom policy source, because they need logic the
language does not have. From here on the difference is one field: everything
that chooses subjects, builds an event or reads a record works on the same
shape for both.

What this module adds to either is the bookkeeping a record needs — which
contract and compiler version produced a module, the digests of the
rule as written and of the code that ran, and the files the run retains.

One difference survives, and has to: a compiled rule can be derived again
from the rule it came from, and is, at replay. Hand-written code cannot be.
So a compiled rule names the module this run produced and the compiler that
produced it, and a hand-written one names neither.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal

from iltero_schemas.ast import AST_VERSION, Target, to_json
from iltero_schemas.ast.nodes import Assertion
from iltero_schemas.compiler import COMPILER_VERSION, RegoModule
from iltero_schemas.compiler import compile as compile_assertion
from iltero_schemas.distribution import ContractIdentity
from iltero_schemas.models.common.assertion import (
    ID_MAX_LENGTH,
    ID_PATTERN,
    TITLE_MAX_LENGTH,
    VERSION_MAX_LENGTH,
    VERSION_PATTERN,
    Stage,
)
from iltero_schemas.models.common.assertion import Target as DeclaredTarget
from iltero_schemas.models.common.excluded_from_stage import ExcludedFromStage
from iltero_schemas.models.common.fields import Digest
from pydantic import BaseModel, ConfigDict, Field

from iltero.assurance.assertions.loader import LoadedAssertion
from iltero.assurance.assertions.validate import is_shipped
from iltero.assurance.contract import contract_identity
from iltero.assurance.evaluation.custom_policy import CUSTOM_REGO, MANIFEST_FILE, CustomPolicy
from iltero.core.fs import atomic_write_private, ensure_output_dir

# How a record says a rule reached the run: written by the project in the assertion language, written by hand,
# shipped in the installed iltero-schemas, or served in the signed bundle of a run a server opened. These are the
# values the contract's ``Provenance.assertion_source`` takes; ``tests/unit/assurance/evaluation/test_compile.py``
# pins them to it.
AssertionSource = Literal["local", "custom_rego", "contract_starter", "server_bundle"]
LOCAL_SOURCE: AssertionSource = "local"
STARTER_SOURCE: AssertionSource = "contract_starter"
SERVER_SOURCE: AssertionSource = "server_bundle"
# Where ``compile --out`` puts its files, under the chosen directory.
OUTPUT_SUBDIR = "assertions"
INDEX_FILE = "compiled.json"
# What an index may name: more rules than a project writes, and a file name that fits every platform.
MAX_ASSERTIONS = 10_000
MAX_NAME = 512
# What a retained document is named, whatever the file it was read from was called.
DOCUMENT_SUFFIX = ".yaml"
# What a hand-written rule's declaration is named: its entry in the source's manifest, canonical.
POLICY_SUFFIX = ".policy.json"


class IndexEntry(BaseModel):
    """One line of the index a stage writes: which rule, which files, and what their digests are."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: Annotated[str, Field(pattern=ID_PATTERN, max_length=ID_MAX_LENGTH)]
    version: Annotated[str, Field(pattern=VERSION_PATTERN, max_length=VERSION_MAX_LENGTH)]
    title: Annotated[str, Field(max_length=TITLE_MAX_LENGTH)]
    source_file: Annotated[str, Field(max_length=MAX_NAME)]
    document_file: Annotated[str, Field(max_length=MAX_NAME)]
    source_digest: Digest
    document_digest: Digest
    assertion_source: AssertionSource
    # Absent for a rule nobody compiled: hand-written code has no module to compare against.
    compiled_digest: Digest | None
    module_file: Annotated[str, Field(max_length=MAX_NAME)]
    ast_file: Annotated[str, Field(max_length=MAX_NAME)] | None
    package: Annotated[str, Field(max_length=MAX_NAME)]
    entrypoint: Annotated[str, Field(max_length=MAX_NAME)]


class CompiledIndex(BaseModel):
    """The index a stage writes beside its programs, as a reader of a record reads it back."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    compiler: dict[str, Any]
    assertions: Annotated[list[IndexEntry], Field(max_length=MAX_ASSERTIONS)]


@dataclass(frozen=True)
class CompiledAssertion:
    """One rule this run will evaluate, however it was written."""

    id: str
    version: str
    # Every stage the rule is evaluated or observed at: one for a rule with a condition.
    stages: tuple[Stage, ...]
    target: Target
    # What the rule's document or manifest entry says it is about, in the contract's document form. A resource of a
    # type it names stays in scope.
    declared_target: DeclaredTarget
    # True for an assertion with no condition of its own, which only scanners' results decide.
    observed_by_scanners: bool
    # The rule as the assertion language reads it. A rule written by hand has none.
    parsed: Assertion | None
    title: str
    # What a person does to make a failing subject meet it, when the author says. A rule written by hand has none.
    remediation: str | None
    module: RegoModule
    # Over the logic: the normalized rule for a compiled one, the code for a written one.
    source_digest: str
    # Over everything the rule declares about itself, as written.
    document_digest: str
    assertion_source: AssertionSource
    # The module this run compiled; a rule nobody compiled has none to name.
    compiled_digest: str | None
    # What the rule says it is, kept as it was written: the author's document, or the manifest entry.
    declaration: tuple[str, bytes]
    # The reading the compiler worked from; a rule nobody compiled has none.
    ast: tuple[str, bytes] | None
    # Where it was read from, as a record carries it.
    source_file: str

    @property
    def stem(self) -> str:
        """``<id>@<version>``: the file name a rule's files are kept under."""
        return f"{self.id}@{self.version}"

    @property
    def module_file(self) -> str:
        """The file the code that ran is kept under."""
        return f"{self.stem}.rego"

    @property
    def retained(self) -> tuple[tuple[str, bytes], ...]:
        """Every file the run keeps for this rule; what the index names is what is written."""
        module = (self.module_file, self.module.source)
        return (self.declaration, module) if self.ast is None else (self.declaration, module, self.ast)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "version": self.version,
            "title": self.title,
            "source_file": self.source_file,
            "document_file": self.declaration[0],
            "source_digest": self.source_digest,
            "document_digest": self.document_digest,
            "assertion_source": self.assertion_source,
            "compiled_digest": self.compiled_digest,
            "module_file": self.module_file,
            "ast_file": None if self.ast is None else self.ast[0],
            "package": self.module.package,
            "entrypoint": self.module.entrypoint,
        }


def from_assertion(loaded: LoadedAssertion, source: AssertionSource) -> CompiledAssertion:
    """A rule written in the assertion language, compiled by the shared contract. ``source`` says where it came from."""
    parsed = loaded.assertion
    module = compile_assertion(parsed)
    stem = f"{parsed.id}@{parsed.version}"
    return CompiledAssertion(
        id=parsed.id,
        version=parsed.version,
        stages=parsed.stages,
        observed_by_scanners=parsed.observed_by_scanners,
        parsed=parsed,
        target=parsed.target,
        declared_target=loaded.declared_target,
        title=loaded.title,
        remediation=loaded.remediation,
        module=module,
        source_digest=loaded.source_digest,
        document_digest=loaded.document_digest,
        assertion_source=source,
        compiled_digest=module.digest,
        declaration=(f"{stem}{DOCUMENT_SUFFIX}", loaded.document),
        ast=(f"{stem}.ast.json", _json_bytes(to_json(parsed))),
        source_file=_portable(loaded.file),
    )


def from_custom_policy(policy: CustomPolicy) -> CompiledAssertion:
    """A rule written by hand, kept as the code that will run."""
    stem = policy.stem
    return CompiledAssertion(
        id=policy.id,
        version=policy.version,
        stages=policy.stages,
        observed_by_scanners=False,
        parsed=None,
        target=policy.target,
        declared_target=policy.declared_target,
        title=policy.title,
        remediation=None,
        module=policy.module,
        source_digest=policy.source_digest,
        document_digest=policy.document_digest,
        assertion_source=CUSTOM_REGO,
        # Nobody compiled this one: there is no module to compare against, and no reading to keep.
        compiled_digest=None,
        declaration=(f"{stem}{POLICY_SUFFIX}", policy.declaration),
        ast=None,
        source_file=_portable(policy.directory / MANIFEST_FILE),
    )


@dataclass(frozen=True)
class CompiledSet:
    """Every compiled assertion, with what compiled them."""

    assertions: tuple[CompiledAssertion, ...]
    compiler_version: str
    contract: ContractIdentity
    # The assertions the stage loaded that its activity does not evaluate, as a stage record lists them.
    excluded_assertions: tuple[ExcludedFromStage, ...]

    def as_dict(self) -> dict[str, Any]:
        ordered = sorted(self.assertions, key=lambda c: (c.id, c.version))
        return {
            "compiler": {
                "version": self.compiler_version,
                "ast_version": AST_VERSION,
                "contract_version": self.contract.version,
                "contract_digest": self.contract.digest,
                "install": self.contract.install,
            },
            "assertions": [compiled.as_dict() for compiled in ordered],
        }


def _portable(file: Path) -> str:
    """The source path as a record carries it: relative to the working directory, or the file's name alone.

    A record is read on another machine, and an absolute path names this
    one's directories and its user. A file from outside the working tree is
    therefore named by its file name; its digest, which the record also
    carries, is what identifies it.
    """
    resolved = file.resolve()
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return resolved.name


def compile_all(
    loaded: Iterable[LoadedAssertion], policies: Iterable[CustomPolicy], excluded: Sequence[ExcludedFromStage]
) -> CompiledSet:
    """Every rule the run will evaluate: the assertions compiled, and the hand-written policies as they are."""
    rules = (
        *(from_assertion(item, STARTER_SOURCE if is_shipped(item) else LOCAL_SOURCE) for item in loaded),
        *(from_custom_policy(policy) for policy in policies),
    )
    return CompiledSet(rules, COMPILER_VERSION, contract_identity(), tuple(excluded))


def compile_served(loaded: Iterable[LoadedAssertion], excluded: Sequence[ExcludedFromStage]) -> CompiledSet:
    """Every rule of a server's bundle, compiled here from the sources the bundle carries."""
    return CompiledSet(
        tuple(from_assertion(item, SERVER_SOURCE) for item in loaded),
        COMPILER_VERSION,
        contract_identity(),
        tuple(excluded),
    )


def write_compiled(compiled: CompiledSet, out_dir: Path) -> list[Path]:
    """Write each assertion's document, its AST and its module, plus an index, under ``out_dir``.

    The document is kept as the bytes that were parsed, beside what was made
    from them, so a record carries the rule an author wrote — and the rule
    that was compiled, not whatever the file says now. Existing
    files with the same names are replaced; nothing else under ``out_dir`` is
    touched.
    """
    target = ensure_output_dir(out_dir / OUTPUT_SUBDIR)
    written: list[Path] = []
    for item in compiled.assertions:
        for name, data in item.retained:
            path = target / name
            atomic_write_private(path, data, durable=True)
            written.append(path)
    index = target / INDEX_FILE
    atomic_write_private(index, _json_bytes(compiled.as_dict()), durable=True)
    written.append(index)
    return written


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
