"""What the record says its rules were, checked and derived again before anything runs.

A record carries, for every rule it evaluated, what the rule said it was and
the program that ran. This module turns that back into rules — and refuses
every one that does not hold up.

A rule written in the assertion language is **re-derived**: the retained
document is parsed, compiled again here, and the result compared to the
document's digest, to the retained reading of the rule and to the
retained program. Nothing the record carries is executed; what runs later is
the program this module produced.

A rule nobody compiled cannot be derived from anything, so what runs again is
the code the record kept. Everything else about it is still checked — the
declaration, the code's digest, and the package the evaluator reads back
from that code, because this is the one place where a record's own bytes are
executed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from iltero_schemas.ast import AssertionSyntaxError, parse_document, source_digest, to_json
from iltero_schemas.ast.document import DocumentError
from iltero_schemas.ast.nodes import Target
from iltero_schemas.canonical import digest, digest_of
from iltero_schemas.compiler import ENTRYPOINT_RULE, RegoModule, package_of
from iltero_schemas.compiler import compile as compile_assertion
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.policy_source import PolicyEntry
from pydantic import ValidationError

from iltero.assurance.adapters._io import load_json
from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.car.record_package import MAX_MEMBER_BYTES, read_member, resolve_member
from iltero.assurance.context.builder import Rule
from iltero.assurance.documents import parsed_document
from iltero.assurance.evaluation.compile import CompiledIndex, IndexEntry
from iltero.assurance.evaluation.custom_policy import CUSTOM_REGO, PACKAGE_ROOT, PackageReader, policy_target
from iltero.core.exceptions import InvalidInputError, contract_problems


@dataclass(frozen=True)
class Rules:
    """Every rule the record cites, re-derived from what it retained."""

    modules: dict[str, RegoModule]
    # What each rule is about, so the scope check applies to every rule the
    # record carries — a compiled one re-derived, a hand-written one as the
    # source declared it. A rule missing here would be one whose subjects
    # nobody checked.
    rules: dict[str, Rule]
    # The rules each stage ran, by assertion id, in the order its index lists them.
    # Each stage packed its own rules into its own bundle.
    stages: dict[Stage, tuple[str, ...]]
    problems: list[Problem]
    # The plan-stage rules post-verify ran again, to settle the checks the plan stage postponed. Post-verify packed
    # them into its bundle with its own.
    settled_at_post_verify: tuple[str, ...]

    def ran_at(self, stage: Stage) -> tuple[str, ...]:
        """Every rule ``stage`` packed into its bundle and ran: its own, then any it settled for the plan stage."""
        settled = self.settled_at_post_verify if stage is Stage.POST_VERIFY else ()
        return (*self.stages.get(stage, ()), *settled)


def _index(record: Record, stage: Stage) -> CompiledIndex:
    """One stage's assertion index, read from the file the record cites for it and checked against its shape."""
    wanted = record.car.stages[stage].assertions.digest
    ref = next((ref for ref in record.car.evidence_refs if ref.digest == wanted), None)
    if ref is None:
        raise InvalidInputError(f"The record does not cite the {stage.value} assertion index it names.")
    document = load_json(resolve_member(record.root, ref.path), max_bytes=MAX_MEMBER_BYTES).document
    try:
        return CompiledIndex.model_validate(document)
    except ValueError as exc:
        raise InvalidInputError(
            f"{ref.path}: This version of the CLI cannot read this assertion index. "
            f"{contract_problems(exc).rstrip('.')}."
        ) from None


def rederive(record: Record, read: PackageReader) -> Rules:
    """Compile every rule of every stage again from the document the record retained, and check the result.

    Nothing from the record is executed: the retained program is only ever
    compared against this fresh one, and a rule is not even compiled until
    it is the rule the record names.
    """
    by_name = {ref.ref_id: ref.path for ref in record.car.evidence_refs}
    modules: dict[str, RegoModule] = {}
    about: dict[str, Rule] = {}
    stages: dict[Stage, tuple[str, ...]] = {}
    problems: list[Problem] = []
    seen: set[str] = set()
    for stage in record.car.stages:
        ran: list[str] = []
        for entry in _index(record, stage).assertions:
            where = f"{entry.id}@{entry.version}"
            if entry.id in seen:
                problems.append(Problem(where, "the record's indexes name this assertion more than once"))
                continue
            seen.add(entry.id)
            rederived = _rule_of(record, entry, by_name, read)
            if isinstance(rederived, Problem):
                problems.append(rederived)
                continue
            modules[entry.id], about[entry.id] = rederived
            ran.append(entry.id)
        stages[stage] = tuple(ran)
    plan = record.car.stages.get(Stage.PLAN)
    postponed = (plan.postponed_checks or []) if plan is not None and Stage.POST_VERIFY in stages else []
    settled = tuple(sorted({check.assertion.id for check in postponed} & set(modules)))
    return Rules(modules, about, stages, problems, settled)


def _rule_of(
    record: Record, entry: IndexEntry, by_name: dict[str, str], read: PackageReader
) -> Problem | tuple[RegoModule, Rule]:
    """One rule of an index: re-derived when it was compiled, checked as retained when it was written by hand."""
    where = f"{entry.id}@{entry.version}"
    if (entry.ast_file is None) != (entry.assertion_source == CUSTOM_REGO):
        return Problem(where, "the index disagrees with itself about how this assertion was written")
    cited = [entry.document_file, entry.module_file, *([entry.ast_file] if entry.ast_file else [])]
    missing = [name for name in cited if name not in by_name]
    if missing:
        return Problem(where, f"the record does not cite {', '.join(missing)}")
    if entry.assertion_source == CUSTOM_REGO:
        return _check_retained(record, entry, by_name, read)
    return _rederive_one(record, entry, by_name, str(entry.ast_file))


def _check_retained(
    record: Record, entry: IndexEntry, by_name: dict[str, str], read: PackageReader
) -> Problem | tuple[RegoModule, Rule]:
    """A rule nobody compiled: the code the record kept is the code that runs again.

    Hand-written policy cannot be derived from anything, so there is nothing
    to compare a fresh compilation against. Everything else is still checked:
    the declaration is the one the record names, the code is the code it
    names, and — because this is the one place a record's own bytes are
    executed — the evaluator is asked what package that code declares, rather
    than the package being assumed from the id.
    """
    where = f"{entry.id}@{entry.version}"
    try:
        declared = json.loads(read_member(record.root, by_name[entry.document_file]).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return Problem(where, "the policy declaration the record retained cannot be read")
    if digest_of(declared) != entry.document_digest:
        return Problem(where, "the policy declaration the record retained is not the one it names")
    path = resolve_member(record.root, by_name[entry.module_file])
    retained = read_member(record.root, by_name[entry.module_file])
    if digest(retained) != entry.source_digest:
        return Problem(where, "the code the record retained is not the code it names")
    try:
        if read(path) != (*PACKAGE_ROOT, entry.id):
            return Problem(where, "the code the record retained declares another policy's package")
    except InvalidInputError:
        return Problem(where, "the code the record retained is not something the evaluator can read")
    rule = _declared_rule(entry, declared)
    if rule is None:
        return Problem(where, "the policy declaration the record retained does not say what it is about")
    package = package_of(entry.id)
    module = RegoModule(entry.id, package, f"data.{package}.{ENTRYPOINT_RULE}", retained, digest(retained))
    return module, rule


def _declared_rule(entry: IndexEntry, declared: dict[str, Any]) -> Rule | None:
    """What a retained policy says it is about, in the shape the scope check reads."""
    try:
        parsed = PolicyEntry.model_validate(declared)
    except ValidationError:
        return None
    return _RetainedRule(entry.id, entry.version, parsed.stage, policy_target(parsed))


@dataclass(frozen=True)
class _RetainedRule:
    """A hand-written rule as its retained declaration describes it."""

    id: str
    version: str
    stage: Stage
    target: Target

    @property
    def stages(self) -> tuple[Stage, ...]:
        """The one stage a hand-written rule is evaluated at."""
        return (self.stage,)


def _rederive_one(
    record: Record, entry: IndexEntry, by_name: dict[str, str], ast_file: str
) -> Problem | tuple[RegoModule, Rule]:
    """One rule: read it, check it is the one the record names, then compile it and check what came out."""
    where = f"{entry.id}@{entry.version}"
    data = read_member(record.root, by_name[entry.document_file])
    try:
        document = parsed_document(data.decode("utf-8"))
        assertion = parse_document(document)
    except (UnicodeDecodeError, DocumentError, AssertionSyntaxError):
        return Problem(where, "the assertion the record retained cannot be read")
    if digest_of(document) != entry.document_digest:
        return Problem(where, "the assertion the record retained is not the document it names")
    if source_digest(assertion) != entry.source_digest:
        return Problem(where, "the assertion the record retained is not the assertion it names")
    ast = load_json(resolve_member(record.root, by_name[ast_file]), max_bytes=MAX_MEMBER_BYTES).document
    if ast != to_json(assertion):
        return Problem(where, "the retained reading of the assertion is not the one it parses to")
    module = compile_assertion(assertion)
    if module.assertion_id != entry.id:
        return Problem(where, "the assertion the record retained is not the one the index names")
    retained = read_member(record.root, by_name[entry.module_file])
    if module.digest != entry.compiled_digest or digest(retained) != module.digest:
        return Problem(where, "the retained program is not what the assertion compiles to")
    return module, assertion
