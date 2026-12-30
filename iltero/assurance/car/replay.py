"""Re-run a record's evaluations from the record itself, and say whether they come out the same.

Verification says the files beside a record are the ones it names. Replay
says something stronger: that the conclusions follow from the evidence. It
re-derives each rule from the document the record retained, recompiles it,
re-evaluates it over the very inputs the record says were evaluated, and
compares every verdict to the one the record carries.

The order matters, because a record is supplied by the party being audited
and replay runs on someone else's machine. Nothing is spawned until the
record has been verified and every program has been **re-derived** rather
than trusted: the retained programs are compared against a fresh
compilation of the retained rules, and a difference stops the run. What
finally runs is the freshly compiled program, under the limits the record
says were in force, with no network and nothing read from outside the
record's own directory.

Two things this refuses to call a reproduction. A check the record says was
never evaluated is not re-run — but the claim is checked, against what the
record retained for that stage (``scope.py``), so "no subject in scope"
cannot be used to keep a check out of a replay; and a run that re-ran nothing is reported as partial,
never as reproduced. An evaluator that is not the one the record names is
not a mismatch but a different question: the run says so, and only says
"reproduced" about what it actually reproduced.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Any, Literal, Self

from iltero_schemas.canonical import digest_of
from iltero_schemas.compiler import COMPILER_VERSION, RegoModule
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, ExecutionBundle
from iltero_schemas.models.common.evaluation_batches import decided_again_order, evaluation_batches
from iltero_schemas.models.common.evaluation_fields import evaluation_fields
from iltero_schemas.models.common.event import AssuranceEvent, OpaEvaluator
from iltero_schemas.models.common.policy_result_differences import PROCESS_FAILURE_REASONS
from iltero_schemas.opa import CAPABILITIES_DIGEST, INPUT_BYTES_PER_PROCESS, EvaluatorFailure
from iltero_schemas.trust import SigningKey

from iltero.assurance.bundle.build import (
    SERVED_KIND,
    EvaluatorBundle,
    ServedBundleIdentity,
    build_bundle_of,
    served_bundle,
)
from iltero.assurance.bundle.served_keys import tarball_entry
from iltero.assurance.bundle.signing_keys import SigningKeysSource, record_keys
from iltero.assurance.bundle.trust import check_kept_bundle, signed_files
from iltero.assurance.car.difference import Difference
from iltero.assurance.car.loaded_record import Problem, Record, load_record, read_cited
from iltero.assurance.car.not_given import not_given_sentences
from iltero.assurance.car.record_evaluations import evaluates_nothing, observe_listed_evaluations
from iltero.assurance.car.rederive import Rules, rederive
from iltero.assurance.car.replay_tally import ReplayTally, replayable
from iltero.assurance.car.scope import scope_differences, sized_inputs
from iltero.assurance.car.stage_inputs import stage_inputs
from iltero.assurance.car.verify import check_record
from iltero.assurance.context.subjects import recorded_name
from iltero.assurance.evaluation.custom_policy import (
    package_reader,
)
from iltero.assurance.evaluation.evaluator import Answer, Sandbox
from iltero.assurance.evaluation.runner import Evaluator
from iltero.assurance.run.explain import sentence, stage_word
from iltero.core.exceptions import IntegrityError, InvalidInputError
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import secure_mkdir

Outcome = Literal["reproduced", "partial", "mismatched", "refused"]
# What a replay ran under, in the words the report uses.
NOT_RUN = "nothing was run"
SAME_EVALUATOR = "the evaluator the record names"
DIFFERENT_EVALUATOR = "a different evaluator than the one the record names"
ENVIRONMENT_MISMATCH = "REPLAY ENVIRONMENT MISMATCH"


@dataclass(frozen=True)
class ReplayReport:
    """What replay found: what it ran under, how much came out the same, and everything that did not."""

    source: PurePath
    evaluator: str
    same_evaluator: bool
    replayed: int
    not_replayable: int
    # Of the not replayable, how many rest on a scanner's report rather than on nothing at all.
    accepted: int
    problems: tuple[Problem, ...]
    differences: tuple[Difference, ...]
    notes: tuple[str, ...] = ()

    @classmethod
    def refused(cls, source: PurePath, problems: tuple[Problem, ...]) -> Self:
        """Nothing was run: the record, or a program it retained, does not hold up."""
        return cls(source, NOT_RUN, False, 0, 0, 0, problems, ())

    @classmethod
    def drift_refused(cls, source: PurePath, found: str) -> Self:
        """Nothing was run: the evaluator here is not the one the record names."""
        return cls(source, ENVIRONMENT_MISMATCH, False, 0, 0, 0, (), (), (found,))

    @property
    def outcome(self) -> Outcome:
        if self.problems:
            return "refused"
        if self.differences or self.evaluator == ENVIRONMENT_MISMATCH:
            return "mismatched"
        # A replay that re-ran no check reproduced nothing.
        return "partial" if self.not_replayable or not self.replayed else "reproduced"

    @property
    def exit_code(self) -> ExitCode:
        return {
            "refused": ExitCode.INTEGRITY_FAILED,
            "mismatched": ExitCode.REPLAY_MISMATCH,
            "partial": ExitCode.COVERAGE_GAP,
            "reproduced": ExitCode.OK,
        }[self.outcome]

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": str(self.source),
            "outcome": self.outcome,
            "evaluator": self.evaluator,
            "same_evaluator": self.same_evaluator,
            "replayed": self.replayed,
            "not_replayable": self.not_replayable,
            "results_accepted": self.accepted,
            "problems": [{"where": p.where, "message": p.said} for p in self.problems],
            "differences": [difference.as_dict() for difference in self.differences],
            "notes": list(self.notes),
            "exit_code": int(self.exit_code),
        }


def compiler_skew(car: CAR) -> list[Problem]:
    """This build's compiler is the one that produced every stage of the record, or it cannot replay it at all."""
    return [
        Problem(
            f"stages.{stage.value}.compiler",
            f"the {stage_word(stage.value)} stage was compiled by version {stage_record.compiler.version!r} and this "
            f"version of the CLI compiles with version {COMPILER_VERSION!r}. Replay requires a version of the CLI "
            "with the same compiler",
        )
        for stage, stage_record in car.stages.items()
        if stage_record.compiler.version != COMPILER_VERSION
    ]


def drifted_from(car: CAR, binary: Any) -> str | None:
    """What differs between the evaluator here and the one the record names, or nothing."""
    for event in car.events_if_listed:
        evaluator = event.provenance.evaluator
        if not isinstance(evaluator, OpaEvaluator):
            continue
        if evaluator.version != binary.version:
            return f"the record names evaluator {evaluator.version}, and the evaluator here is {binary.version}"
        if evaluator.digest != binary.digest:
            return "the record names an evaluator of the same version but a different binary"
        if evaluator.limits.capabilities_digest != CAPABILITIES_DIGEST:
            return (
                "the record's evaluations ran under a different list of functions than this version of the CLI allows"
            )
    return None


def sandbox_of(car: CAR) -> Sandbox:
    """The limits the record says were in force; a replay under different limits is not a replay."""
    limits = {
        (event.provenance.evaluator.limits.timeout_seconds, event.provenance.evaluator.limits.memory_limit.bytes)
        for event in car.events_if_listed
        if isinstance(event.provenance.evaluator, OpaEvaluator)
    }
    if not limits:
        raise InvalidInputError("The record names no evaluator, so there is nothing to replay.")
    if len(limits) != 1:
        raise InvalidInputError(
            "The record's evaluations ran under different limits, so one replay cannot run them all."
        )
    timeout_seconds, memory_bytes = next(iter(limits))
    return Sandbox(timeout_seconds=timeout_seconds, memory_bytes=memory_bytes)


def _compare(event: AssuranceEvent, answer: Answer, recorded: dict[str, Any]) -> list[Difference]:
    """Every way a replayed verdict can differ from the recorded one.

    The observations are evidence and can be large, so a difference in them
    names what differed and the two digests, not the two documents. An error
    that comes from the policy and its input is a verdict like any other.
    """
    now_found = evaluation_fields(answer, event.subject.kind, event.subject.key)
    stage, assertion_id, subject = event.evaluation.stage.value, event.assertion.id, recorded_name(event.subject)
    differences = [
        Difference(stage, assertion_id, subject, field, recorded[field], value)
        for field, value in (
            ("status", now_found.status),
            ("status_reason", now_found.status_reason),
            ("policy_reason", now_found.policy_reason),
        )
        if recorded[field] != value
    ]
    if recorded["observations"] != now_found.observations:
        was, now = recorded["observations"] or {}, now_found.observations or {}
        changed = sorted({*was, *now} - {key for key in was if key in now and was[key] == now[key]})
        field = f"observations ({', '.join(changed)})"
        differences.append(Difference(stage, assertion_id, subject, field, digest_of(was), digest_of(now)))
    return differences


def _replay_events(
    record: Record, stage: Stage, rules: Rules, bundle: EvaluatorBundle, evaluator: Evaluator
) -> tuple[list[Difference], list[Problem], int]:
    """Re-evaluate every check of ``stage`` the record says was evaluated, in the batches an evaluation uses."""
    differences: list[Difference] = []
    problems: list[Problem] = []
    events = record.car.listed_events
    decided = [events[index] for index in decided_again_order(record.car, stage=stage)]
    cited = sized_inputs(record, {event.provenance.input_digest or "" for event in decided})
    inputs = {recorded: each.document for recorded, each in cited.items()}
    # An input that is not retained, or is larger than a group may be, has no size to group by. Its assertion is
    # reported and not run again, so the size it is given here decides no group that runs.
    sizes = {event.provenance.input_digest or "": 0 for event in decided}
    sizes.update({recorded: each.size for recorded, each in cited.items() if each.size <= INPUT_BYTES_PER_PROCESS})
    not_run: dict[str, str] = {}
    for event in decided:
        found = cited.get(event.provenance.input_digest or "")
        if found is None:
            not_run[event.assertion.id] = "the record does not retain what these assertions were evaluated over"
        elif found.size > INPUT_BYTES_PER_PROCESS:
            not_run[event.assertion.id] = "the record retains an evaluation input larger than an evaluator is given"
    batches = evaluation_batches(record.car, stage, sizes)
    replayed = 0
    for batch in batches:
        group = [(events[index], record.document["events"][index]) for index in batch]
        assertion_id = group[0][0].assertion.id
        if assertion_id not in rules.ran_at(stage):
            problems.append(
                Problem(
                    assertion_id,
                    f"the record lists this evaluation under the {stage_word(stage.value)} stage, "
                    f"but that stage's assertions do not include it",
                )
            )
            continue
        module = rules.modules.get(assertion_id)
        contexts = [inputs.get(event.provenance.input_digest or "") for event, _ in group]
        if module is None:
            problems.append(Problem(assertion_id, "the record does not retain the program of this assertion"))
            continue
        if assertion_id in not_run:
            problems.append(Problem(assertion_id, not_run[assertion_id]))
            continue
        answers = evaluator.evaluate(bundle.tarball, bundle.tarball_digest, assertion_id, contexts).answers
        for (event, recorded), answer in zip(group, answers, strict=True):
            if isinstance(answer, EvaluatorFailure) and answer.reason in PROCESS_FAILURE_REASONS:
                problems.append(Problem(f"{assertion_id} about {recorded_name(event.subject)}", _failed(answer)))
            else:
                differences.extend(_compare(event, answer, recorded["evaluation"]))
                replayed += 1
    return differences, problems, replayed


def _failed(answer: EvaluatorFailure) -> str:
    """Why a check could not be re-run here; this is about this machine, not about the record."""
    return f"the evaluator here did not answer ({answer.reason}). This says nothing about the recorded verdict"


def _bundles(
    record: Record,
    rules: Rules,
    binary: Any,
    keys: Mapping[str, SigningKey],
    *,
    work_dir: Path,
    base: Path,
    compare: bool,
) -> dict[Stage, EvaluatorBundle] | Problem:
    """Pack the re-derived programs of each stage that has a check to re-run, and check each bundle.

    Every such stage is packed and compared before anything runs, so a bad
    bundle in a later stage stops the replay before an earlier stage's checks
    are run. A stage with a check to re-run and no rule is the record's fault.
    With ``compare`` false (a different evaluator was allowed), the bundles are
    packed and not compared: another evaluator may pack other bytes.
    """
    to_run = {event.evaluation.stage for event in record.car.events_if_listed if replayable(event)}
    bundles: dict[Stage, EvaluatorBundle] = {}
    for stage in sorted(to_run, key=list(Stage).index):
        assertion_ids = rules.ran_at(stage)
        where = f"stages.{stage.value}.bundle"
        if not assertion_ids:
            return Problem(
                where, "the record has evaluations to re-run at this stage, and the stage's index lists no assertion"
            )
        recorded = record.car.stages[stage].execution.bundle
        modules = [rules.modules[assertion_id] for assertion_id in assertion_ids]
        if recorded is not None and recorded.kind == SERVED_KIND:
            found = _served(record, stage, modules, recorded, keys, work_dir=work_dir, base=base)
            if isinstance(found, Problem):
                return found
            bundles[stage] = found
            continue
        bundle = build_bundle_of(modules, binary, work_dir=work_dir / stage.value, base=base)
        if compare and (recorded is None or bundle.tarball_digest != recorded.tarball_digest):
            return Problem(where, "the programs the record cites do not pack to the bundle it names")
        bundles[stage] = bundle
    return bundles


def _served(
    record: Record,
    stage: Stage,
    modules: list[RegoModule],
    recorded: ExecutionBundle,
    keys: Mapping[str, SigningKey],
    *,
    work_dir: Path,
    base: Path,
) -> EvaluatorBundle | Problem:
    """The bundle a server served the stage, as the record kept it, once it binds every re-derived program.

    The served bundle is signed, so it cannot be packed again here. Its
    signature must verify with a key in ``keys``, and each program re-derived
    from the record must be byte for byte the bundle's file of that name.
    The evaluator then takes each module from the bundle that ran.
    """
    where = f"stages.{stage.value}.bundle"
    # Found as the shared contract finds it: by the stage's own entry, else by the digest the stage names it by.
    refs = record.car.evidence_refs
    entry = tarball_entry(record.car, stage, recorded.tarball_digest)
    data = None if entry is None else read_cited(record, refs[entry].path)
    if data is None:
        return Problem(where, "the record does not keep the bundle the server sent this stage")
    try:
        signed = signed_files(data, keys)
        content_digest = check_kept_bundle(
            signed,
            content_digest=recorded.content_digest,
            key_id=recorded.key_id,
            capabilities_digest=recorded.capabilities_digest,
        )
    except IntegrityError as exc:
        return Problem(where, exc.message)
    if any(signed.files.get(f"{module.assertion_id}.rego") != module.source for module in modules):
        return Problem(where, "a program the record cites is not the bundle's file of that name")
    if recorded.signing_keys_file_digest is None:
        return Problem(
            where, "the stage names no signing keys file that the bundle the server sent was checked against"
        )
    identity = ServedBundleIdentity(
        recorded.tarball_digest, content_digest, signed.key_id, recorded.signing_keys_file_digest
    )
    return served_bundle(data, identity, work_dir=work_dir / stage.value, base=base)


def replay(
    target: Path,
    evaluator_for: Any,
    binary: Any,
    *,
    work_dir: Path,
    base: Path,
    allow_different_evaluator: bool,
    signing_keys_source: SigningKeysSource,
) -> ReplayReport:
    """Re-run the record at ``target``, stage by stage, and compare every verdict to the one it carries.
    ``signing_keys_source`` gives the keys its served bundles are checked against.

    Each stage's rules are re-derived and packed into that stage's own bundle,
    and each check runs against the bundle of the stage it belongs to.
    """
    record = load_record(target)
    # Nothing is spawned until the record has been checked and every program re-derived: a record is
    # supplied by the party being audited, and replay runs on someone else's machine.
    # The record's files are read once: the evaluations of a runtime check's files are shown to the tally as they are
    # read, and the tally is used only if the record holds.
    tally = ReplayTally()
    verified = check_record(record, signing_keys_source, observer=tally)
    not_given = not_given_sentences(verified.problems, record.car, signing_keys_source)
    if not_given is not None:
        # Nothing that could be checked is wrong, but a check that runs again needs what was not given.
        refusal = IntegrityError("The record was not replayed, because something needed to check it was not given.")
        refusal.next_steps = not_given
        raise refusal
    if verified.problems:
        return ReplayReport.refused(record.source, verified.problems)
    # No program starts for a record whose files were not all read.
    observe_listed_evaluations(record, verified.runtime, tally)
    skew = compiler_skew(record.car)
    if skew:
        return ReplayReport.refused(record.source, tuple(skew))
    if evaluates_nothing(record.car):
        # A stage required to evaluate no assertion records no evaluation. The record holds, but replay re-runs
        # nothing, so it is partial and never reproduced.
        return ReplayReport(
            record.source,
            NOT_RUN,
            False,
            0,
            0,
            0,
            (),
            (),
            ("The record carries no evaluation, so nothing was replayed.",),
        )
    # The parse runs in its own private directory; the bundle's is made later, and must be fresh.
    parse_dir = work_dir.parent / "parse"
    secure_mkdir(parse_dir, base=base)
    rules = rederive(record, package_reader(binary, parse_dir))
    if rules.problems:
        return ReplayReport.refused(record.source, tuple(rules.problems))
    drift = drifted_from(record.car, binary)
    if drift is not None and not allow_different_evaluator:
        return ReplayReport.drift_refused(
            record.source, f"{sentence(drift)} Use --allow-different-evaluator to replay anyway."
        )
    # What the record claims about itself is checked whether or not anything runs.
    differences = [*scope_differences(record, rules, tally.subjects, verified.resolutions), *stage_inputs(record)]
    if tally.replayable_count == 0:
        # No verdict here came from an evaluator this build can run — every check was answered by a
        # scanner elsewhere, or never evaluated at all. Nothing is spawned, and the record is
        # reported as partial rather than reproduced.
        return ReplayReport(
            source=record.source,
            evaluator=NOT_RUN,
            same_evaluator=False,
            replayed=0,
            not_replayable=tally.total,
            accepted=tally.decided_by_scanner_count,
            problems=(),
            differences=tuple(differences),
            notes=("No evaluation in this record was run by an evaluator this version of the CLI can run again.",),
        )
    # Every stage's programs are packed and compared before any check runs.
    bundles = _bundles(
        record,
        rules,
        binary,
        record_keys(record.car, signing_keys_source),
        work_dir=work_dir,
        base=base,
        compare=drift is None,
    )
    if isinstance(bundles, Problem):
        return ReplayReport.refused(record.source, (bundles,))
    evaluator = evaluator_for(sandbox_of(record.car))
    notes = (
        []
        if drift is None
        else [f"{sentence(drift)} The CLI compared the set of programs, not the bundle they packed to."]
    )
    problems: list[Problem] = []
    replayed = 0
    for stage, bundle in bundles.items():
        stage_differences, stage_problems, stage_replayed = _replay_events(record, stage, rules, bundle, evaluator)
        differences.extend(stage_differences)
        problems.extend(stage_problems)
        replayed += stage_replayed
    return ReplayReport(
        source=record.source,
        evaluator=DIFFERENT_EVALUATOR if drift else SAME_EVALUATOR,
        same_evaluator=drift is None,
        replayed=replayed,
        not_replayable=tally.not_replayable_count,
        accepted=tally.decided_by_scanner_count,
        problems=tuple(problems),
        differences=tuple(differences),
        notes=tuple(notes),
    )
