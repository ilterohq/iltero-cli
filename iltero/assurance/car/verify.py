"""The CLI's own checks of a record: against itself and against the files it cites.

These are the checks only a reader holding the files can make. The digests
show that the files beside the record are the ones it names, and nothing
more: whoever can edit the record can recompute them. The contract's
verifier then decides the record's trust level (``verified``). What is
checked here is everything that can be checked offline: every
cited file is present with the digest and size the record gives it; the
programs and documents an auditor reads are the ones the record commits to;
the events file holds the events the record carries; the counts add up and
the verdict is the one the coverage produces; the record's own id follows
from the run and the unit. A mismatch anywhere is an integrity failure, and
then no other claim is made at all: a tampered record's own words about
itself are worth nothing.

The record is validated against the contract before any of this, so a
hostile document is refused as input rather than crashing a check, and every
path in it is known to stay inside the record's own directory. The trust
anchor is never taken from what is being verified.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace

from iltero_schemas.admission import NO_KEPT_FILES
from iltero_schemas.assertions import SHIPPED_ASSERTIONS
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_bundles import served_bundle_results
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.stages import integrity_problems
from iltero_schemas.models.iac.runtime_evaluation_reading import EvaluationObserver
from iltero_schemas.models.iac.runtime_file_checks import RuntimeFileProblems
from iltero_schemas.models.iac.runtime_record_rows import row_events
from iltero_schemas.models.iac.runtime_resolution_files import RUNTIME_FILE_REF_ID_FOLDERS
from iltero_schemas.trust import SigningKey

from iltero.assurance.adapters._io import load_json
from iltero.assurance.assertions.built_in import STAGE_OF, shipped_check_digest
from iltero.assurance.bundle.signing_keys import SigningKeysSource, record_keys
from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car.assertion_index import cited_index
from iltero.assurance.car.kept_bundles import event_bundle_problems, served_bundle_notes
from iltero.assurance.car.kept_files import as_problems, kept_findings, record_kept_files
from iltero.assurance.car.kept_inputs import input_problems
from iltero.assurance.car.loaded_record import Problem, Record, read_cited
from iltero.assurance.car.not_given import with_key_words
from iltero.assurance.car.read_back import first_difference
from iltero.assurance.car.record_evaluations import assertions_the_events_name
from iltero.assurance.car.record_package import (
    MANIFEST_FILE,
    MAX_MEMBER_BYTES,
    MAX_TOTAL_BYTES,
    resolve_member,
    written_paths_problem,
)
from iltero.assurance.car.resolutions import Resolutions, resolutions_of
from iltero.assurance.car.unpackaged import unpackaged_problems
from iltero.assurance.evaluation.compile import STARTER_SOURCE, CompiledIndex, IndexEntry
from iltero.assurance.evaluation.custom_policy import CUSTOM_REGO
from iltero.assurance.iac.car.binding import binding_problems
from iltero.assurance.iac.runtime.identities_limit import refuse_applied_identities_over_the_limit
from iltero.assurance.image.build.record_checks import image_build_problems
from iltero.assurance.image.deploy.record_checks import image_deploy_problems
from iltero.assurance.image.scan.record_checks import external_image_scan_problems
from iltero.assurance.run.explain import stage_word
from iltero.assurance.run.layout import RUN_FILE
from iltero.assurance.run.stage_scope import NOT_SUPPORTED, SCOPE_KEYS, same_scope
from iltero.core.exceptions import IntegrityError, InvalidInputError

UNREFERENCED = "UNREFERENCED"
# The most bytes the files beside a record may hold together before ``verify`` reads any of them. That is the evidence
# a record may cite, plus room for what a record package adds: the record itself, its README file and its list of
# bundles.
MAX_READ_BYTES = MAX_TOTAL_BYTES + MAX_MEMBER_BYTES


@dataclass(frozen=True)
class RecordChecks:
    """What the CLI's own checks of a record found: every problem, the notes for a reader, and the files the record's
    stages kept, read once, with the keys the record's served bundles are checked against."""

    problems: tuple[Problem, ...]
    notes: tuple[str, ...]
    kept_files: KeptFiles
    keys: Mapping[str, SigningKey]
    # What reading a runtime check's files gave: ``None`` for a record of another kind, and until the files of the
    # stages kept are checked (``kept_findings``).
    runtime: RuntimeFileProblems | None

    @property
    def resolutions(self) -> Resolutions | None:
        """The resources that resolve to the record's unit, as its resolution files gave them, or ``None`` when the
        record is not a runtime check or its files do not give every resolution."""
        return resolutions_of(None if self.runtime is None else self.runtime.resolutions_read)


def _refuse_too_much_to_read(record: Record) -> None:
    """Refuse a record whose files hold more than ``MAX_READ_BYTES`` together, before any of them is read.

    The CLI adds up the sizes the files have on disk, not the sizes the record states for them. It counts each file the
    record cites and each file a record package's manifest lists, once. A missing file or a link is skipped here, and
    the checks that read the file report it.
    """
    paths = {ref.path for ref in record.car.evidence_refs} | set(record.manifest or {})
    total = 0
    for path in sorted(paths):
        try:
            total += resolve_member(record.root, path).lstat().st_size
        except (OSError, InvalidInputError):
            continue
        if total > MAX_READ_BYTES:
            raise IntegrityError(
                f"{record.source}: The files beside the record hold more than {MAX_READ_BYTES} bytes, more than a "
                "record may cite. The CLI read none of the files the record cites."
            )


def _size_on_disk(record: Record, path: str) -> int | None:
    """The size of the file at ``path`` without opening it, or ``None`` when it is not there or cannot be looked at."""
    try:
        return resolve_member(record.root, path).lstat().st_size
    except (OSError, InvalidInputError):
        return None


def _cited_files(record: Record) -> list[Problem]:
    """Every file the record cites is here, with the digest and the size the record gives it."""
    problems: list[Problem] = []
    total = 0
    for ref in record.car.evidence_refs:
        if record.manifest is not None and ref.path not in record.manifest:
            problems.append(Problem(ref.path, "the record cites this file and the manifest does not list it"))
            continue
        total += ref.size_bytes
        if total > MAX_TOTAL_BYTES:
            problems.append(Problem(ref.path, f"the record cites more than {MAX_TOTAL_BYTES} bytes of evidence"))
            break
        if ref.ref_id.startswith(RUNTIME_FILE_REF_ID_FOLDERS):
            # The contract reads each evaluation and resolution file when it checks them, and checks its digest. A file
            # that is not given is a different problem from a file that changed, and it says which. Only the size is
            # looked at here, without reading the file.
            if _size_on_disk(record, ref.path) not in (None, ref.size_bytes):
                problems.append(Problem(ref.path, "does not match the size the record gives it"))
            continue
        data = read_cited(record, ref.path)
        if data is None:
            problems.append(Problem(ref.path, "the record cites this file and it cannot be read here"))
        elif digest(data) != ref.digest:
            problems.append(Problem(ref.path, "does not match the digest the record gives it"))
        elif len(data) != ref.size_bytes:
            problems.append(Problem(ref.path, "does not match the size the record gives it"))
    return problems


def _manifest(record: Record) -> tuple[list[Problem], list[str]]:
    """In a record package, every file is in the manifest with its digest, and every file is accounted for."""
    problems: list[Problem] = []
    notes: list[str] = []
    if record.manifest is None:
        return problems, notes
    for path, expected in sorted(record.manifest.items()):
        data = read_cited(record, path)
        if data is None:
            problems.append(Problem(path, "the manifest names this file and it cannot be read here"))
        elif digest(data) != expected:
            problems.append(Problem(path, "does not match the digest the manifest gives it"))
    listed = set(record.manifest) | {MANIFEST_FILE}
    for file in sorted(record.root.rglob("*")):
        if file.is_file():
            relative = file.relative_to(record.root).as_posix()
            if relative not in listed:
                notes.append(f"{UNREFERENCED} {relative}")
    return problems, notes


def _assertions(record: Record) -> list[Problem]:
    """The rule an auditor reads is the rule that ran: each assertion file has the digest the index gives it."""
    problems: list[Problem] = []
    by_name = {ref.ref_id: ref for ref in record.car.evidence_refs}
    by_events = written_by_hand(record.car)
    activity = ACTIVITIES[record.car.change.activity]
    for stage in record.car.stages:
        index = cited_index(record, stage)
        if isinstance(index, Problem):
            problems.append(index)
            continue
        named = _events_name_the_index(record, stage, index)
        if named is not None:
            problems.append(named)
        for item in index.assertions:
            # The document's digest is over what it parses to, not over its bytes, so only a reader
            # that parses it can bind it; ``record replay`` does. Here the program's bytes are bound.
            # A rule nobody compiled has no reading to keep and no module to compare against, so what
            # binds it is the code itself: its digest is the digest the record cites for the rule.
            # Which kind it is comes from the field that says so — and from the events, which say it
            # too, so a record cannot put a compiled rule on the weaker path by blanking one of them.
            written = item.assertion_source == CUSTOM_REGO
            # A built-in check is the shipped one: compiled from the shipped document, at the stage where the
            # record's activity evaluates it.
            if item.id in STAGE_OF and (
                written
                or item.id not in activity.always_evaluated.get(stage, frozenset())
                or item.document_digest != shipped_check_digest(item.id)
                or _shipped_problem(item) is not None
            ):
                problems.append(
                    Problem(
                        item.id,
                        f"is not the shipped built-in check that a run of the {activity.name} activity evaluates "
                        f"at the {stage_word(stage.value)} stage",
                    )
                )
                continue
            # A rule the record calls a shipped starter is the shipped one.
            starter = _shipped_problem(item) if item.assertion_source == STARTER_SOURCE else None
            if starter is not None:
                problems.append(Problem(item.id, starter))
                continue
            if written != (item.id in by_events):
                problems.append(Problem(item.id, "the record disagrees with itself about how this rule was written"))
                continue
            expected = item.source_digest if written else item.compiled_digest
            for key, name in (
                ("document_file", item.document_file),
                ("module_file", item.module_file),
                ("ast_file", item.ast_file),
            ):
                if name is None:
                    continue
                ref = by_name.get(name)
                if ref is None:
                    problems.append(Problem(name, "the record does not cite this assertion file"))
                elif key == "module_file" and ref.digest != expected:
                    problems.append(Problem(ref.path, "is not the program the record says ran"))
    return problems


def _events_name_the_index(record: Record, stage: Stage, index: CompiledIndex) -> Problem | None:
    """A stage's events name exactly the assertions its index lists: each id, at its version, with its document.

    Every other check of a rule reads the index. Without this, the events could name a rule the index does not.
    A post-verify evaluation about a resource checks again a check the plan stage postponed. Its rule is the plan
    stage's, so the plan stage's index lists it, and the contract holds it to a postponed check.
    """
    in_events = assertions_the_events_name(record.car, stage)
    in_index = {(item.id, item.version, item.document_digest) for item in index.assertions}
    if in_events == in_index:
        return None
    return Problem(f"stages.{stage.value}.assertions", "the index does not list the assertions the events name")


def _shipped_problem(item: IndexEntry) -> str | None:
    """Why ``item`` is not the assertion the installed iltero-schemas ships under its id, or None when it is.

    The document, its version and the program compiled from it must all be the shipped ones.
    """
    shipped = SHIPPED_ASSERTIONS.get(item.id)
    if shipped is None:
        return "is not an assertion the installed iltero-schemas ships"
    if item.version != shipped.version:
        return f"is at version {item.version}, and the installed iltero-schemas ships version {shipped.version}"
    if (item.document_digest, item.compiled_digest) != (shipped.digest, shipped.compiled_digest):
        return "is not the document or the program the installed iltero-schemas ships under this id and version"
    return None


def _redaction_policy(record: Record) -> list[Problem]:
    """The record keeps the redaction policy its stages name, so a reader can see what the policy hides.

    The file is found by its digest, the policy digest itself. Its bytes were checked with every cited file.
    """
    named = {entry.redaction.policy.digest for entry in record.car.stages.values()}
    kept = {ref.digest for ref in record.car.evidence_refs}
    return [
        Problem("evidence_refs", f"does not keep the redaction policy {policy} the stages name")
        for policy in sorted(named - kept)
    ]


def _events(record: Record) -> list[Problem]:
    """The file the record cites for its events holds exactly the events the record carries.

    A file is found by its digest, never by its path: a record package stores the same
    file under a different name, and the digest is what the record commits to.
    """
    problems: list[Problem] = []
    by_digest = {ref.digest: ref for ref in record.car.evidence_refs}
    for stage, entry in record.car.stages.items():
        if entry.events is None:
            continue  # a runtime check's stage names no events file: its evaluations are in the files its body lists
        ref = by_digest.get(entry.events.digest)
        if ref is None:
            problems.append(Problem(f"stages.{stage.value}.events", "the record does not cite the file it names"))
            continue
        if read_cited(record, ref.path) is None:
            continue  # already reported as a cited file that cannot be read
        try:
            events = load_json(
                resolve_member(record.root, ref.path), max_bytes=MAX_MEMBER_BYTES, markers_allowed=True
            ).document.get("events")
        except InvalidInputError:
            problems.append(Problem(ref.path, "cannot be read as the events file"))
            continue
        own = [event for event in record.document["events"] if event["evaluation"]["stage"] == stage.value]
        if events != own or entry.events.count != len(own):
            problems.append(Problem(ref.path, f"does not hold the events the record carries for {stage.value}"))
    return problems


def _internals(record: Record) -> list[Problem]:
    """The record is written as the contract writes it, in its canonical form.

    Its counts, its verdicts and its own id are checked with the files it kept (``kept_findings``).
    """
    car = record.car
    problems: list[Problem] = []
    if record.bytes != canonical_bytes(record.document):
        problems.append(Problem(record.source.name, "is not the canonical form of the record it holds"))
    # The contract writes every field, null when it has no value. A field left out reads differently from a null.
    differs = first_difference(car, record.document)
    if differs is not None:
        problems.append(Problem(differs or record.source.name, "is not written as the contract writes the record"))
    return problems


# Stages every version that records a scope expects by default. A record can never call one of them
# "not supported", whichever version wrote it. A stage a later version learns to run is not
# added here, so that version still accepts the records older versions wrote.
NEVER_UNSUPPORTED = frozenset({Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY})


def _scope(record: Record) -> list[Problem]:
    """The record's scope holds up against this version and against the run's record beside it.

    A stage it calls not supported must not be one every version
    expects. Inside a run's directory, it must name the same scope as ``run.json``.
    """
    problems = [
        Problem(
            f"out_of_scope.{item.stage.value}",
            "says a stage is not supported, although every version expects that stage",
        )
        for item in record.car.out_of_scope
        if item.reason == NOT_SUPPORTED and item.stage in NEVER_UNSUPPORTED
    ]
    run_file = record.root / RUN_FILE
    if record.manifest is None and run_file.is_file():
        try:
            run = load_json(run_file, max_bytes=MAX_MEMBER_BYTES, required_keys=SCOPE_KEYS)
            agrees = same_scope(run.document, record.document)
        except InvalidInputError:
            agrees = False
        if not agrees:
            problems.append(Problem("out_of_scope", f"names other stages in scope than {RUN_FILE} beside it"))
    return problems


def written_by_hand(car: CAR) -> set[str]:
    """Which rules the events say nobody compiled; the index says it too, and the two have to agree."""
    events = [*car.events_if_listed, *row_events(car)]
    return {event.assertion.id for event in events if event.provenance.assertion_source == CUSTOM_REGO}


def own_checks(record: Record, signing_keys_source: SigningKeysSource) -> RecordChecks:
    """The checks of a record that only a reader holding its files can make, except the checks the contract makes of the
    files its stages kept (``kept_findings``): every file it cites, the programs and documents it commits to, its
    events, its evaluation inputs, its scope and its bindings. ``signing_keys_source`` gives the keys its served bundles
    are checked against. Files that hold more than a record may cite are refused with ``IntegrityError`` before any is
    read. So are applied identities documents that name more resources or characters than a runtime check is resolved
    against, before any evaluation file is read."""
    _refuse_too_much_to_read(record)
    # Reading the kept files opens no evaluation file, and the applied identities are refused before one is read.
    files = record_kept_files(record)
    refuse_applied_identities_over_the_limit(record, files.identities)
    manifest_problems, notes = _manifest(record)
    unpackaged, unpackaged_notes = unpackaged_problems(record)
    keys = record_keys(record.car, signing_keys_source)
    served_notes = served_bundle_notes(
        record.car, served_bundle_results(record.car, files.served_bundles, keys, es256_signature_verifies), keys
    )
    problems = [
        *_cited_files(record),
        *manifest_problems,
        *unpackaged,
        *_assertions(record),
        *_events(record),
        *event_bundle_problems(record),
        *_redaction_policy(record),
        *_internals(record),
        *_scope(record),
        *as_problems(record.car, input_problems(record.car, files.inputs)),
        *(Problem(where, what) for where, what in binding_problems(record.car)),
        *image_build_problems(record),
        *image_deploy_problems(record),
        *external_image_scan_problems(record),
    ]
    return RecordChecks(tuple(problems), (*notes, *unpackaged_notes, *served_notes), files, keys, None)


def unopened_checks(record: Record, signing_keys_source: SigningKeysSource) -> RecordChecks:
    """The checks of a record whose own integrity fails, made without opening any file it cites. No file is kept, and
    the problems are the ones the integrity checks find, which say why the record fails."""
    problems = [Problem(where, what) for where, what in integrity_problems(record.car)]
    paths = written_paths_problem(record.car)
    if paths is not None:
        problems.append(Problem("evidence_refs", paths))
    return RecordChecks(tuple(problems), (), NO_KEPT_FILES, record_keys(record.car, signing_keys_source), None)


def check_record(
    record: Record, signing_keys_source: SigningKeysSource, observer: EvaluationObserver | None = None
) -> RecordChecks:
    """Check a record that has already been read, as far as the reader can: ``own_checks`` and the checks of the files
    its stages kept (``kept_findings``). Each file of a runtime check is read once. ``observer``, when given, is shown
    each evaluation of each evaluation file once, and what it keeps holds for the record only when ``problems`` is
    empty and ``runtime`` says the evaluation files were read completely."""
    checks = own_checks(record, signing_keys_source)
    found = kept_findings(record, checks.kept_files, checks.keys, observer)
    problems = (
        *checks.problems,
        *with_key_words(as_problems(record.car, found.problems), record.car, signing_keys_source),
    )
    return replace(checks, problems=problems, runtime=found.runtime)
