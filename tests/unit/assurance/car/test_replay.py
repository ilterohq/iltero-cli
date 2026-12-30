"""Replay refuses before it runs anything, checks what the record left out, and says what it ran under."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from iltero_schemas.ast.document import load_document
from iltero_schemas.canonical import digest, digest_of
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.compiler import COMPILER_VERSION
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event import OpaEvaluator
from iltero_schemas.opa import (
    CAPABILITIES_DIGEST,
    EVALUATIONS_PER_PROCESS,
    INPUT_BYTES_PER_PROCESS,
    EvaluatorFailure,
    PolicyAnswer,
)

from iltero.assurance.car import replay as replay_module
from iltero.assurance.car.difference import Difference
from iltero.assurance.car.loaded_record import Problem
from iltero.assurance.car.record_package import CAR_FILE, read_record
from iltero.assurance.car.replay import (
    DIFFERENT_EVALUATOR,
    ENVIRONMENT_MISMATCH,
    NOT_RUN,
    SAME_EVALUATOR,
    ReplayReport,
    compiler_skew,
    drifted_from,
    replay,
    sandbox_of,
)
from iltero.assurance.car.scope import CitedInput
from iltero.assurance.evaluation.evaluator import Evaluation, Sandbox
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.conftest import rewrite_record
from tests.signing_keys_helper import signing_keys_source

BINARY = OpaBinary(Path("/opa"), "0" * 64, "1.20.2", "override")
LIMITS: dict[str, Any] = {
    "timeout_seconds": 30.0,
    "memory_limit": {"bytes": 536870912, "enforced": False, "kind": "none"},
    "max_output_bytes": 1054720,
    "evaluations_per_process": 64,
    "input_bytes_per_process": 16 * 1024 * 1024,
    "capabilities_digest": CAPABILITIES_DIGEST,
    "platform": "linux-x86_64",
}


@dataclass
class RefusingEvaluator:
    """An evaluator that must never be asked: it proves nothing ran before the record was checked."""

    asked: list[str] = field(default_factory=list)

    def evaluate(self, bundle: Path, bundle_digest: str, assertion_id: str, contexts: Sequence[Any]) -> Evaluation:
        raise AssertionError(f"replay ran {assertion_id} before the record was checked")

    def configured_limits(self) -> dict[str, Any]:
        return LIMITS


def _evaluator_for(sandbox: Sandbox) -> RefusingEvaluator:
    raise AssertionError("replay built an evaluator before the record was checked")


# The bundle every evaluation of the record names, as its stage does.
BUNDLE: dict[str, Any] = {
    "kind": "local_bundle",
    "tarball_digest": "sha256:" + "b" * 64,
    "content_digest": None,
    "key_id": None,
}


def _evaluated(unit: Path, **change: Any) -> None:
    """Give the record's events an evaluator, as a record of a real evaluation has."""

    def edit(car: dict[str, Any]) -> None:
        for event in car["events"]:
            event["provenance"]["evaluator"] = {
                "engine": "opa",
                "version": BINARY.version,
                "digest": BINARY.digest,
                "limits": LIMITS,
            }
            event["provenance"]["bundle"] = dict(BUNDLE)
        for stage in car["stages"].values():
            stage["execution"] = {
                "evaluator": {"engine": "opa", "version": BINARY.version, "digest": BINARY.digest},
                "bundle": {**BUNDLE, "capabilities_digest": CAPABILITIES_DIGEST, "signing_keys_file_digest": None},
                "reason": None,
                "detail": None,
            }
        for dotted, value in change.items():
            node: Any = car
            parts = dotted.split(".")
            for key in parts[:-1]:
                node = node[key]
            node[parts[-1]] = value

    rewrite_record(unit, edit)


def _replay(
    unit: Path, tmp_path: Path, *, binary: OpaBinary = BINARY, allow_different_evaluator: bool = False
) -> ReplayReport:
    return replay(
        unit,
        _evaluator_for,
        binary,
        work_dir=tmp_path / "w",
        base=tmp_path,
        allow_different_evaluator=allow_different_evaluator,
        signing_keys_source=signing_keys_source(),
    )


def test_the_limits_a_record_was_evaluated_under_are_the_limits_it_is_replayed_under(recorded: Path) -> None:
    unit = recorded / "units" / "root"
    _evaluated(unit)
    car, _ = read_record(unit / CAR_FILE)
    sandbox = sandbox_of(car)
    assert sandbox.timeout_seconds == 30.0 and sandbox.memory_bytes == 536870912


def test_a_record_that_names_no_evaluator_has_nothing_to_replay_under(recorded: Path) -> None:
    car, _ = read_record(recorded / "units" / "root" / CAR_FILE)
    with pytest.raises(InvalidInputError, match="names no evaluator"):
        sandbox_of(car)


def test_a_record_whose_checks_ran_under_different_limits_has_no_one_replay(recorded: Path) -> None:
    unit = recorded / "units" / "root"
    _evaluated(unit)

    def vary(car: dict[str, Any]) -> None:
        car["events"][0]["provenance"]["evaluator"]["limits"] = {**LIMITS, "timeout_seconds": 5.0}

    rewrite_record(unit, vary)
    car, _ = read_record(unit / CAR_FILE)
    with pytest.raises(InvalidInputError, match="different limits"):
        sandbox_of(car)


@pytest.mark.parametrize(
    ("binary", "expected"),
    [
        (BINARY, None),
        (OpaBinary(Path("/opa"), "1" * 64, "1.20.2", "override"), "a different binary"),
        (OpaBinary(Path("/opa"), "0" * 64, "1.19.0", "override"), "the evaluator here is 1.19.0"),
    ],
    ids=["the same evaluator", "another binary", "another version"],
)
def test_drift_names_what_differs(recorded: Path, binary: OpaBinary, expected: str | None) -> None:
    unit = recorded / "units" / "root"
    _evaluated(unit)
    car, _ = read_record(unit / CAR_FILE)
    found = drifted_from(car, binary)
    assert (found is None) if expected is None else (expected in str(found))


def test_a_record_whose_evaluator_differs_is_refused_before_anything_runs(recorded: Path, tmp_path: Path) -> None:
    unit = recorded / "units" / "root"
    _evaluated(unit)
    other = OpaBinary(Path("/opa"), "1" * 64, "1.20.2", "override")
    report = _replay(unit, tmp_path, binary=other)
    assert report.exit_code is ExitCode.REPLAY_MISMATCH and report.outcome == "mismatched"
    assert report.evaluator == ENVIRONMENT_MISMATCH and report.replayed == 0
    assert any("--allow-different-evaluator" in note for note in report.notes)


def test_a_record_compiled_by_another_build_is_refused(recorded: Path, tmp_path: Path) -> None:
    unit = recorded / "units" / "root"
    _evaluated(unit, **{"stages.plan.compiler.version": "0.0.1-other"})
    car, _ = read_record(unit / CAR_FILE)
    (problem,) = compiler_skew(car)
    assert (
        COMPILER_VERSION in problem.message
        and "Replay requires a version of the CLI with the same compiler" in problem.message
    )
    report = _replay(unit, tmp_path)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED and report.evaluator == NOT_RUN


def _forge(unit: Path, name_glob: str, alter: Callable[[bytes], bytes]) -> None:
    """Alter a retained file and repair every digest that names it, as a forger would.

    The file's own entry in the register, the index that names it, the
    index's entry, and the stage's digest of the index all have to
    agree, or verification stops before re-derivation is reached.
    """
    assertions = unit / "plan" / "assertions"
    # Sorted, because the order a folder lists its files differs between platforms.
    # A shipped starter is refused before re-derivation, as not the one the contract ships, so forge a project rule.
    candidates = [
        p for p in sorted(assertions.glob(name_glob)) if "compiled" not in p.name and not p.name.startswith("ILT.")
    ]
    changed = [p for p in candidates if alter(p.read_bytes()) != p.read_bytes()]
    assert changed, "the alteration changes no retained file"
    target = changed[0]
    altered = alter(target.read_bytes())
    target.write_bytes(altered)
    index_file = assertions / "compiled.json"
    index = json.loads(index_file.read_bytes())
    repaired: dict[str, str] = {}
    for entry in index["assertions"]:
        if target.name == entry["document_file"]:
            # A forger repairs what the index and the events say about the document: its digest is over what it
            # parses to.
            entry["document_digest"] = digest_of(load_document(altered.decode("utf-8")))
            repaired[entry["id"]] = entry["document_digest"]
        elif target.name == entry["module_file"]:
            entry["compiled_digest"] = digest(altered)
    index_bytes = (json.dumps(index, indent=2, sort_keys=True) + "\n").encode("utf-8")
    index_file.write_bytes(index_bytes)

    def repair(car: dict[str, Any]) -> None:
        for event in car["events"]:
            if event["assertion"]["id"] in repaired:
                event["assertion"]["digest"] = repaired[event["assertion"]["id"]]
        owed = {
            (e["assertion"]["id"], e["assertion"]["version"], e["assertion"]["digest"])
            for e in car["events"]
            if e["evaluation"]["stage"] == "plan"
        }
        car["stages"]["plan"]["coverage"]["assertions_required"]["required_assertion_digest"] = (
            required_assertion_digest(owed)
        )
        for ref in car["evidence_refs"]:
            if ref["ref_id"] == target.name:
                ref["digest"], ref["size_bytes"] = digest(altered), len(altered)
            if ref["ref_id"] == f"plan/{index_file.name}":
                ref["digest"], ref["size_bytes"] = digest(index_bytes), len(index_bytes)
        car["stages"]["plan"]["assertions"]["digest"] = digest(index_bytes)

    rewrite_record(unit, repair)


@pytest.mark.parametrize(
    ("file", "alter", "message"),
    [
        ("*.yaml", lambda data: data.replace(b"resource.after", b"resource.before"), "is not the assertion it names"),
        (
            "*.ast.json",
            lambda data: data.replace(b'"path": "resource.after', b'"path": "resource.before'),
            "is not the one it parses to",
        ),
        (
            "*.rego",
            lambda data: data + b"\n# a line the compiler never writes\n",
            "is not what the assertion compiles to",
        ),
    ],
    ids=["the rule", "its reading", "its program"],
)
def test_a_retained_file_that_is_not_what_the_index_names_is_refused(
    recorded_with_own_rule: Path, tmp_path: Path, file: str, alter: Callable[[bytes], bytes], message: str
) -> None:
    """Every digest is repaired, so only re-deriving the rule can tell."""
    unit = recorded_with_own_rule / "units" / "root"
    _evaluated(unit)
    _forge(unit, file, alter)
    report = _replay(unit, tmp_path)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED, report.problems
    assert any(message in str(problem) for problem in report.problems), report.problems


def test_a_record_that_does_not_verify_is_refused_before_anything_runs(recorded: Path, tmp_path: Path) -> None:
    unit = recorded / "units" / "root"
    _evaluated(unit)
    artifact = next((unit / "artifacts").iterdir())
    artifact.write_bytes(artifact.read_bytes() + b" ")
    report = _replay(unit, tmp_path)
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert report.outcome == "refused" and report.replayed == 0 and report.evaluator == NOT_RUN


def test_the_report_says_what_it_ran_under() -> None:
    reproduced = ReplayReport(Path("car.json"), SAME_EVALUATOR, True, 3, 0, 0, (), ())
    assert reproduced.outcome == "reproduced" and reproduced.exit_code is ExitCode.OK
    partial = ReplayReport(Path("car.json"), SAME_EVALUATOR, True, 0, 2, 0, (), ())
    assert partial.outcome == "partial" and partial.exit_code is ExitCode.COVERAGE_GAP
    drifted = ReplayReport(Path("car.json"), DIFFERENT_EVALUATOR, False, 3, 0, 0, (), ())
    assert drifted.outcome == "reproduced" and drifted.as_dict()["same_evaluator"] is False
    accepted = ReplayReport(Path("car.json"), NOT_RUN, False, 0, 2, 2, (), ())
    assert accepted.outcome == "partial" and accepted.as_dict()["results_accepted"] == 2


def test_a_replay_that_re_ran_no_check_is_partial_never_reproduced() -> None:
    """A record of a stage required to evaluate no assertion holds no evaluation, so replay re-runs nothing."""
    nothing = ReplayReport(Path("car.json"), NOT_RUN, False, 0, 0, 0, (), ())
    assert nothing.outcome == "partial" and nothing.exit_code is ExitCode.COVERAGE_GAP


def _fake_event(stage: Stage, assertion: str, key: str, input_digest: str, document_digest: str = "sha256:a") -> Any:
    """An event of a record as replay reads it: evaluated by OPA over a bundle and an input, about a subject with no
    local name."""
    return SimpleNamespace(
        evaluation=SimpleNamespace(stage=stage),
        assertion=SimpleNamespace(id=assertion, version="1", digest=document_digest),
        subject=SimpleNamespace(kind="resource", key=key),
        provenance=SimpleNamespace(
            evaluator=OpaEvaluator.model_construct(), bundle=dict(BUNDLE), input_digest=input_digest
        ),
    )


PASSED = {"status": "pass", "status_reason": None, "policy_reason": "ok", "observations": {}}
STOPPED = {"status": "error", "status_reason": "policy_evaluation_error", "policy_reason": None, "observations": None}


@dataclass
class RecordingEvaluator:
    """Gives every input one answer, a pass unless told otherwise, and keeps which inputs each process was given."""

    answer: PolicyAnswer | EvaluatorFailure | None = None
    processes: list[tuple[str, list[Any]]] = field(default_factory=list)

    def evaluate(self, bundle: Path, bundle_digest: str, assertion_id: str, contexts: Sequence[Any]) -> Evaluation:
        self.processes.append((assertion_id, list(contexts)))
        if self.answer is not None:
            return Evaluation([self.answer] * len(contexts), LIMITS)
        return Evaluation([PolicyAnswer(each["subject"], "pass", "ok", {}) for each in contexts], LIMITS)


def _outcome(
    monkeypatch: pytest.MonkeyPatch,
    stage: Stage,
    events: list[Any],
    postponed: list[Any],
    assertions: list[str],
    *,
    sizes: dict[str, int] | None = None,
    missing: frozenset[str] = frozenset(),
    recorded: dict[str, Any] | None = None,
    answer: PolicyAnswer | EvaluatorFailure | None = None,
) -> tuple[RecordingEvaluator, list[Difference], list[Problem], int]:
    car = SimpleNamespace(
        listed_events=events,
        events_if_listed=events,
        stages={Stage.PLAN: SimpleNamespace(postponed_checks=postponed)},
    )
    document = {"events": [{"evaluation": recorded or PASSED} for _ in events]}
    record = SimpleNamespace(car=car, document=document)
    inputs = {
        event.provenance.input_digest: CitedInput(
            {"input": event.provenance.input_digest, "subject": {"kind": "resource", "key": event.subject.key}},
            (sizes or {}).get(event.provenance.input_digest, 1),
        )
        for event in events
        if event.provenance.input_digest not in missing
    }
    monkeypatch.setattr(replay_module, "sized_inputs", lambda _record, _wanted: inputs)
    monkeypatch.setattr(replay_module, "recorded_name", lambda subject: subject.key)
    rules = SimpleNamespace(ran_at=lambda _stage: tuple(assertions), modules={name: object() for name in assertions})
    bundle = SimpleNamespace(tarball=Path("/bundle"), tarball_digest="sha256:" + "b" * 64)
    evaluator = RecordingEvaluator(answer)
    differences, problems, replayed = replay_module._replay_events(  # noqa: SLF001
        record,
        stage,
        rules,
        bundle,
        evaluator,  # type: ignore[arg-type]
    )
    return evaluator, differences, problems, replayed


def _replayed_events(*args: Any, **given: Any) -> tuple[RecordingEvaluator, int]:
    """What was run, for events that all come out as the record says."""
    evaluator, differences, problems, replayed = _outcome(*args, **given)
    assert differences == [] and problems == []
    return evaluator, replayed


def test_more_inputs_than_one_process_takes_are_replayed_in_groups_of_the_contract_s_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    count = EVALUATIONS_PER_PROCESS + 6
    events = [_fake_event(Stage.PLAN, "ILT.A.X", f"k{index}", f"sha256:{index}") for index in range(count)]
    evaluator, replayed = _replayed_events(monkeypatch, Stage.PLAN, events, [], ["ILT.A.X"])
    assert [len(contexts) for _name, contexts in evaluator.processes] == [EVALUATIONS_PER_PROCESS, 6]
    assert replayed == count
    given = [context["input"] for _name, contexts in evaluator.processes for context in contexts]
    assert given == [f"sha256:{index}" for index in range(count)]


def test_groups_are_cut_by_the_size_of_the_bytes_the_record_keeps(monkeypatch: pytest.MonkeyPatch) -> None:
    events = [_fake_event(Stage.PLAN, "ILT.A.X", f"k{index}", f"sha256:{index}") for index in range(3)]
    large = {f"sha256:{index}": INPUT_BYTES_PER_PROCESS // 2 for index in range(2)}
    evaluator, replayed = _replayed_events(monkeypatch, Stage.PLAN, events, [], ["ILT.A.X"], sizes=large)
    assert [len(contexts) for _name, contexts in evaluator.processes] == [2, 1]
    assert replayed == 3


def test_checks_the_plan_stage_postponed_are_replayed_at_post_verify_after_its_own_in_the_plan_stage_s_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    own = [_fake_event(Stage.POST_VERIFY, "ILT.A.OWN", key, f"sha256:own-{key}") for key in ("o1", "o2")]
    settled = [
        _fake_event(Stage.POST_VERIFY, "ILT.A.SETTLED", key, f"sha256:settled-{key}", "sha256:s")
        for key in ("s2", "s1")
    ]
    postponed = [
        SimpleNamespace(key=("ILT.A.SETTLED", "1", "sha256:s", "s1")),
        SimpleNamespace(key=("ILT.A.SETTLED", "1", "sha256:s", "s2")),
    ]
    # The settled assertion sorts before the stage's own, and still runs after it.
    evaluator, replayed = _replayed_events(
        monkeypatch, Stage.POST_VERIFY, [*settled, *own], postponed, ["ILT.A.OWN", "ILT.A.SETTLED"]
    )
    assert [(name, [c["input"] for c in contexts]) for name, contexts in evaluator.processes] == [
        ("ILT.A.OWN", ["sha256:own-o1", "sha256:own-o2"]),
        ("ILT.A.SETTLED", ["sha256:settled-s1", "sha256:settled-s2"]),
    ]
    assert replayed == 4


ONE = [_fake_event(Stage.PLAN, "ILT.A.X", "k", "sha256:0")]


def _one(monkeypatch: pytest.MonkeyPatch, **given: Any) -> tuple[RecordingEvaluator, Any, Any, int]:
    return _outcome(monkeypatch, Stage.PLAN, ONE, [], ["ILT.A.X"], **given)


def test_a_policy_that_stops_on_its_input_again_is_reproduced(monkeypatch: pytest.MonkeyPatch) -> None:
    failure = EvaluatorFailure("policy_evaluation_error", "it stopped")
    _, differences, problems, replayed = _one(monkeypatch, recorded=STOPPED, answer=failure)
    assert (differences, problems, replayed) == ([], [], 1)


@pytest.mark.parametrize("reason", ["policy_evaluation_error", "output_overflow", "output_contract_violation"])
def test_a_recorded_pass_whose_policy_gives_no_answer_here_is_a_difference(
    monkeypatch: pytest.MonkeyPatch, reason: Any
) -> None:
    _, differences, problems, _ = _one(monkeypatch, answer=EvaluatorFailure(reason, "it stopped"))
    assert problems == []
    assert [(each.field, each.recorded, each.replayed) for each in differences][:2] == [
        ("status", "pass", "error"),
        ("status_reason", None, reason),
    ]


@pytest.mark.parametrize("reason", ["evaluator_timeout", "evaluator_memory_limit", "evaluator_crash"])
def test_an_evaluator_that_fails_here_says_nothing_about_the_record(
    monkeypatch: pytest.MonkeyPatch, reason: Any
) -> None:
    _, differences, problems, replayed = _one(monkeypatch, answer=EvaluatorFailure(reason, "it stopped"))
    assert (differences, replayed) == ([], 0)
    assert [problem.message for problem in problems] == [
        f"the evaluator here did not answer ({reason}). This says nothing about the recorded verdict"
    ]


def test_an_input_the_record_does_not_keep_is_reported_and_nothing_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    evaluator, _, problems, replayed = _one(monkeypatch, missing=frozenset({"sha256:0"}))
    assert evaluator.processes == [] and replayed == 0
    assert [problem.message for problem in problems] == [
        "the record does not retain what these assertions were evaluated over"
    ]


def test_an_input_larger_than_an_evaluator_is_given_is_reported_and_nothing_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evaluator, _, problems, replayed = _one(monkeypatch, sizes={"sha256:0": INPUT_BYTES_PER_PROCESS + 1})
    assert evaluator.processes == [] and replayed == 0
    assert [problem.message for problem in problems] == [
        "the record retains an evaluation input larger than an evaluator is given"
    ]
