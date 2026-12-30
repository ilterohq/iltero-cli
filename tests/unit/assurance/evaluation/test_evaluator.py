"""The evaluator's sandbox and its reading of what the process produced, with the process faked."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import iltero_schemas
import pytest
from iltero_schemas.compiler import OBSERVATIONS_MAX_BYTES
from iltero_schemas.opa import (
    ANSWER_BUDGET_BYTES,
    CAPABILITIES,
    CAPABILITIES_DIGEST,
    EVALUATIONS_PER_PROCESS,
    EVALUATOR_MEMORY_MIN_BYTES,
    INPUT_BYTES_PER_PROCESS,
    KILL_GRACE_SECONDS,
    STANDARD_ERROR_CAP_BYTES,
    EvaluatorFailure,
    PolicyAnswer,
    evaluator_arguments,
    evaluator_query,
    process_output_limit_bytes,
)

from iltero.assurance.car.report.display import reason_sentence
from iltero.assurance.evaluation import evaluator as mod
from iltero.assurance.evaluation.evaluator import OpaAssertionEvaluator, Sandbox
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError, UsageError
from iltero.core.subprocess import MEMORY_LIMIT_KIND, memory_limit_enforceable, minimal_env
from tests.unit.assurance.conftest import completed, fake_runner

SANDBOX = Sandbox(timeout_seconds=5.0, memory_bytes=256 * 1024 * 1024)
ANSWER = {"subject": None, "status": "pass", "reason": "assert: true", "observations": {}}
MODULE_BYTES = b'package iltero.assertions["ILT.A.X"]\n'


def _stdout(pairs: list[list[Any]]) -> bytes:
    return json.dumps({"result": [{"expressions": [{"value": pairs}]}]}).encode()


def _errors(code: str, message: str) -> bytes:
    return json.dumps({"errors": [{"code": code, "message": message}]}).encode()


@pytest.fixture
def spawn(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {"reply": completed(stdout=_stdout([[0, [ANSWER]]]))}
    monkeypatch.setattr(mod, "run", fake_runner(seen))
    return seen


def pack(path: Path, members: dict[str, bytes]) -> tuple[Path, str]:
    """A real packed bundle holding ``members``, and its prefixed digest."""
    with tarfile.open(path, "w:gz") as packed:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            packed.addfile(info, io.BytesIO(data))
    return path, "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def bundle(tmp_path: Path) -> tuple[Path, str]:
    return pack(tmp_path / "bundle.tar.gz", {"/ILT.A.X.rego": MODULE_BYTES, "/.manifest": b"{}"})


@pytest.fixture
def evaluator(state: Path) -> OpaAssertionEvaluator:
    binary = OpaBinary(path=state.parent / "opa", sha256="0" * 64, version="1.20.2", source="override")
    return OpaAssertionEvaluator(binary, SANDBOX, work_dir=state / "run", base=state)


def test_sandbox_bounds() -> None:
    with pytest.raises(UsageError):
        Sandbox(0.0, None)
    with pytest.raises(UsageError):
        Sandbox(3601.0, None)
    with pytest.raises(UsageError):
        Sandbox(1.0, EVALUATOR_MEMORY_MIN_BYTES - 1)


def test_the_process_runs_under_the_sandbox(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    path, digest = bundle
    evaluation = evaluator.evaluate(path, digest, "ILT.A.X", [{"subject": None}])
    assert isinstance(evaluation.answers[0], PolicyAnswer)
    argv = spawn["argv"]
    assert argv[1] == "eval"
    for flag in ("--strict-builtin-errors", "--fail", "--capabilities"):
        assert flag in argv
    assert argv[argv.index("--timeout") + 1] == "5000ms"
    assert argv[-1] == evaluator_query("ILT.A.X")
    assert "--bundle" not in argv
    assert argv[argv.index("--data") + 1] == "ILT.A.X.rego"
    assert (evaluator.work_dir / "ILT.A.X.rego").read_bytes() == MODULE_BYTES
    assert not Path(argv[argv.index("--input") + 1]).is_absolute()
    assert not Path(argv[argv.index("--capabilities") + 1]).is_absolute()
    assert spawn["cwd"] == evaluator.work_dir
    assert spawn["timeout_seconds"] == 5.0 + KILL_GRACE_SECONDS
    assert spawn["mem_bytes"] == SANDBOX.memory_bytes
    assert spawn["max_stdout"] == process_output_limit_bytes(1)
    assert spawn["expected_sha256"] == "0" * 64
    assert spawn["env"] == minimal_env(home=evaluator.work_dir, tmp=evaluator.work_dir)
    assert (evaluator.work_dir / argv[argv.index("--capabilities") + 1]).read_bytes() == CAPABILITIES
    assert json.loads((evaluator.work_dir / "ILT.A.X.input.json").read_text()) == {"contexts": [{"subject": None}]}


def test_a_parent_secret_never_reaches_the_child(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "never")
    evaluator.evaluate(*bundle, "ILT.A.X", [{}])
    assert "AWS_SECRET_ACCESS_KEY" not in spawn["env"]


def test_the_bundle_digest_is_checked_before_anything_runs(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    path, _ = bundle
    with pytest.raises(IntegrityError, match="does not have the expected digest"):
        evaluator.evaluate(path, "sha256:" + "f" * 64, "ILT.A.X", [{}])
    assert "argv" not in spawn


def test_a_bundle_digest_without_its_prefix_is_refused(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    path, digest = bundle
    with pytest.raises(IntegrityError, match="does not start with"):
        evaluator.evaluate(path, digest.removeprefix("sha256:"), "ILT.A.X", [{}])
    assert "argv" not in spawn


def test_a_module_stored_without_a_leading_slash_is_found(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], tmp_path: Path
) -> None:
    served = pack(tmp_path / "served.tar.gz", {"ILT.A.X.rego": MODULE_BYTES, ".manifest": b"{}"})
    evaluator.evaluate(*served, "ILT.A.X", [{}])
    assert (evaluator.work_dir / "ILT.A.X.rego").read_bytes() == MODULE_BYTES


def test_a_bundle_without_the_module_is_an_integrity_failure(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    with pytest.raises(IntegrityError, match="does not hold"):
        evaluator.evaluate(*bundle, "ILT.A.Y", [{}])
    assert "argv" not in spawn


def test_a_module_changed_between_groups_is_refused_before_the_next_start(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    starts: list[int] = []

    def change_module(cwd: Path) -> None:
        starts.append(1)
        (cwd / "ILT.A.X.rego").write_bytes(MODULE_BYTES + b"x := 1\n")
        spawn["reply"] = completed(stdout=_stdout([[i, [ANSWER]] for i in range(EVALUATIONS_PER_PROCESS)]))

    monkeypatch.setattr(mod, "run", fake_runner(spawn, change_module))
    with pytest.raises(IntegrityError, match="changed after the CLI read it"):
        evaluator.evaluate(*bundle, "ILT.A.X", [{}] * (EVALUATIONS_PER_PROCESS + 1))
    assert starts == [1]


def test_a_module_replaced_by_a_link_is_refused_before_the_next_start(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def replace_with_link(cwd: Path) -> None:
        elsewhere = cwd.parent / "elsewhere.rego"
        elsewhere.write_bytes(MODULE_BYTES)
        (cwd / "ILT.A.X.rego").unlink()
        (cwd / "ILT.A.X.rego").symlink_to(elsewhere)
        spawn["reply"] = completed(stdout=_stdout([[i, [ANSWER]] for i in range(EVALUATIONS_PER_PROCESS)]))

    monkeypatch.setattr(mod, "run", fake_runner(spawn, replace_with_link))
    with pytest.raises(IntegrityError, match="cannot read back the policy module"):
        evaluator.evaluate(*bundle, "ILT.A.X", [{}] * (EVALUATIONS_PER_PROCESS + 1))


def test_inputs_are_evaluated_in_bounded_groups_with_a_proportional_output_cap(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []

    def reply_per_group(cwd: Path) -> None:
        group = json.loads((cwd / "ILT.A.X.input.json").read_text())["contexts"]
        calls.append(len(group))
        spawn["reply"] = completed(stdout=_stdout([[i, [ANSWER]] for i in range(len(group))]))

    monkeypatch.setattr(mod, "run", fake_runner(spawn, reply_per_group))
    evaluation = evaluator.evaluate(*bundle, "ILT.A.X", [{}] * (EVALUATIONS_PER_PROCESS + 3))
    assert calls == [EVALUATIONS_PER_PROCESS, 3]
    assert len(evaluation.answers) == EVALUATIONS_PER_PROCESS + 3
    assert spawn["max_stdout"] == process_output_limit_bytes(3)
    assert ANSWER_BUDGET_BYTES > OBSERVATIONS_MAX_BYTES


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        (completed(overflowed=True, returncode=-9), "output_overflow"),
        (completed(timed_out=True, returncode=-9), "evaluator_timeout"),
        (
            completed(returncode=2, stdout=_errors("eval_cancel_error", "context deadline exceeded")),
            "evaluator_timeout",
        ),
        (completed(returncode=2, stdout=_errors("rego_type_error", "undefined function http.send")), "evaluator_crash"),
        (completed(returncode=-11, signal=11), "evaluator_crash"),
        (completed(stdout=b"not json"), "evaluator_crash"),
        (completed(stdout=b"{}"), "evaluator_crash"),
        (
            completed(stdout=json.dumps({"result": [{"expressions": [{"value": {"a": 1}}]}]}).encode()),
            "evaluator_crash",
        ),
        (completed(stdout=b"[" * 100000), "output_overflow"),
    ],
)
def test_every_failure_is_named(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str], reply: Any, reason: str
) -> None:
    spawn["reply"] = reply
    evaluation = evaluator.evaluate(*bundle, "ILT.A.X", [{}, {}])
    assert len(evaluation.answers) == 2
    assert all(isinstance(a, EvaluatorFailure) and a.reason == reason for a in evaluation.answers), evaluation.answers


def test_a_timeout_or_memory_word_inside_a_value_does_not_change_the_failure_kind(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    spawn["reply"] = completed(
        returncode=2,
        stdout=_errors("eval_builtin_error", 'to_number: parsing "timeout out of memory AKIA123": invalid syntax'),
    )
    evaluation = evaluator.evaluate(*bundle, "ILT.A.X", [{}])
    failure = evaluation.answers[0]
    assert isinstance(failure, EvaluatorFailure) and failure.reason == "policy_evaluation_error"
    assert failure.detail.endswith("eval_builtin_error: to_number") and "AKIA" not in failure.detail


def test_the_evaluators_own_message_is_kept_for_other_errors(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    spawn["reply"] = completed(returncode=2, stdout=_errors("rego_type_error", "undefined function http.send"))
    failure = evaluator.evaluate(*bundle, "ILT.A.X", [{}]).answers[0]
    assert isinstance(failure, EvaluatorFailure) and failure.detail.endswith(
        "rego_type_error: undefined function http.send"
    )
    spawn["reply"] = completed(returncode=1, stderr=b"fatal error: first line\nsecond line")
    failure = evaluator.evaluate(*bundle, "ILT.A.X", [{}]).answers[0]
    assert isinstance(failure, EvaluatorFailure) and failure.detail.endswith("exit code 1): fatal error: first line")


def test_answers_are_placed_by_position_and_gaps_are_named(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    bad = {**ANSWER, "status": "error"}
    spawn["reply"] = completed(stdout=_stdout([[2, [ANSWER]], [0, [bad]], [2, [ANSWER]]]))
    answers = evaluator.evaluate(*bundle, "ILT.A.X", [{}, {}, {}]).answers
    assert isinstance(answers[0], EvaluatorFailure) and answers[0].reason == "output_contract_violation"
    assert isinstance(answers[1], EvaluatorFailure) and "no answer" in str(answers[1].detail)
    assert isinstance(answers[2], EvaluatorFailure) and "more than one" in str(answers[2].detail)
    spawn["reply"] = completed(stdout=_stdout([]))
    answers = evaluator.evaluate(*bundle, "ILT.A.X", [{}]).answers
    assert isinstance(answers[0], EvaluatorFailure) and answers[0].reason == "output_contract_violation"


def test_a_non_finite_number_in_a_context_is_an_input_error(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    with pytest.raises(InvalidInputError, match="not JSON data"):
        evaluator.evaluate(*bundle, "ILT.A.X", [{"x": float("nan")}])


def test_the_environment_records_what_was_in_force(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    spawn["reply"] = completed(stdout=_stdout([[0, [ANSWER]]]), memory_limit_bytes=EVALUATOR_MEMORY_MIN_BYTES)
    environment = evaluator.evaluate(*bundle, "ILT.A.X", [{}]).limits
    assert environment["timeout_seconds"] == 5.0 and environment["capabilities_digest"] == CAPABILITIES_DIGEST
    assert environment["evaluations_per_process"] == EVALUATIONS_PER_PROCESS
    assert environment["input_bytes_per_process"] == INPUT_BYTES_PER_PROCESS
    assert environment["max_output_bytes"] == ANSWER_BUDGET_BYTES
    assert "-" in environment["platform"]
    if memory_limit_enforceable():
        assert environment["memory_limit"] == {
            "bytes": EVALUATOR_MEMORY_MIN_BYTES,
            "enforced": True,
            "kind": MEMORY_LIMIT_KIND,
        }
    else:
        assert environment["memory_limit"] == {"bytes": SANDBOX.memory_bytes, "enforced": False, "kind": "none"}
    assert evaluator.evaluate(*bundle, "ILT.A.X", []).answers == []


@pytest.mark.parametrize(
    ("enforceable", "reason", "kind"),
    [(True, "evaluator_memory_limit", MEMORY_LIMIT_KIND), (False, "evaluator_crash", "none")],
)
def test_running_out_of_memory_is_a_memory_limit_failure_only_where_a_limit_was_recorded(
    evaluator: OpaAssertionEvaluator,
    spawn: dict[str, Any],
    bundle: tuple[Path, str],
    monkeypatch: pytest.MonkeyPatch,
    enforceable: bool,
    reason: str,
    kind: str,
) -> None:
    monkeypatch.setattr(mod, "memory_limit_enforceable", lambda: enforceable)
    applied = EVALUATOR_MEMORY_MIN_BYTES if enforceable else None
    spawn["reply"] = completed(returncode=2, stderr=b"fatal error: runtime: out of memory", memory_limit_bytes=applied)
    evaluation = evaluator.evaluate(*bundle, "ILT.A.X", [{}])
    failure = evaluation.answers[0]
    assert isinstance(failure, EvaluatorFailure) and failure.reason == reason
    assert evaluation.limits["memory_limit"]["kind"] == kind


CALL_CASES: list[dict[str, Any]] = json.loads(
    (Path(iltero_schemas.__file__).parent / "vectors" / "opa" / "call_cases.json").read_text(encoding="utf-8")
)


def test_the_evaluator_is_started_with_the_arguments_the_contract_gives(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    evaluator.evaluate(*bundle, "ILT.A.X", [{}])
    assert spawn["argv"] == evaluator_arguments(
        binary=str(evaluator.binary.path),
        capabilities_file=evaluator.capabilities.name,
        module_file="ILT.A.X.rego",
        input_file="ILT.A.X.input.json",
        timeout_seconds=SANDBOX.timeout_seconds,
        query=evaluator_query("ILT.A.X"),
    )


@pytest.mark.parametrize(
    "case",
    [case for case in CALL_CASES if case["kind"] == "process_failure" and case["expected"] is not None],
    ids=lambda case: case["name"],
)
def test_a_failed_process_is_named_as_the_contract_vectors_name_it(
    case: dict[str, Any], state: Path, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    process = case["process"]
    binary = OpaBinary(path=state.parent / "opa", sha256="0" * 64, version="1.20.2", source="override")
    sandbox = Sandbox(process["timeout_seconds"], EVALUATOR_MEMORY_MIN_BYTES)
    evaluator = OpaAssertionEvaluator(binary, sandbox, work_dir=state / "run", base=state)
    spawn["reply"] = completed(
        returncode=process["exit_code"],
        signal=process["ending_signal"],
        stderr=process["standard_error"].encode(),
        stdout=process["standard_output"].encode(),
        timed_out=process["timed_out"],
        overflowed=process["printed_past_the_cap"],
        memory_limit_bytes=EVALUATOR_MEMORY_MIN_BYTES if process["memory_limit_applied"] else None,
    )
    expected = case["expected"]
    detail = expected["detail"]
    if expected["reason"] == "output_overflow":
        # The vector's cap is its own; the CLI caps a group of one input by the contract's formula.
        detail = f"printed more than {process_output_limit_bytes(1)} bytes"
    answer = evaluator.evaluate(*bundle, "ILT.A.X", [{}]).answers[0]
    assert answer == EvaluatorFailure(expected["reason"], detail)


def test_a_host_memory_limit_below_the_least_the_evaluator_needs_is_refused(
    evaluator: OpaAssertionEvaluator,
    spawn: dict[str, Any],
    bundle: tuple[Path, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mod, "memory_limit_enforceable", lambda: True)
    spawn["reply"] = completed(stdout=_stdout([[0, [ANSWER]]]), memory_limit_bytes=EVALUATOR_MEMORY_MIN_BYTES - 1)
    with pytest.raises(EvaluatorError, match=r"ulimit -Hd"):
        evaluator.evaluate(*bundle, "ILT.A.X", [{}])


def test_a_host_memory_limit_of_exactly_the_least_the_evaluator_needs_is_accepted(
    evaluator: OpaAssertionEvaluator,
    spawn: dict[str, Any],
    bundle: tuple[Path, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mod, "memory_limit_enforceable", lambda: True)
    spawn["reply"] = completed(stdout=_stdout([[0, [ANSWER]]]), memory_limit_bytes=EVALUATOR_MEMORY_MIN_BYTES)
    evaluation = evaluator.evaluate(*bundle, "ILT.A.X", [{}])
    assert evaluation.limits["memory_limit"]["bytes"] == EVALUATOR_MEMORY_MIN_BYTES


def test_a_host_memory_limit_below_the_least_stops_the_evaluation_after_the_first_group(
    evaluator: OpaAssertionEvaluator,
    spawn: dict[str, Any],
    bundle: tuple[Path, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mod, "memory_limit_enforceable", lambda: True)
    starts: list[int] = []
    real = spawn["reply"]
    spawn["reply"] = completed(stdout=real.stdout, memory_limit_bytes=EVALUATOR_MEMORY_MIN_BYTES - 1)
    monkeypatch.setattr(mod, "answers_from_output", lambda stdout, count: starts.append(count) or [])
    with pytest.raises(EvaluatorError):
        evaluator.evaluate(*bundle, "ILT.A.X", [{}] * (EVALUATIONS_PER_PROCESS * 3))
    assert starts == [EVALUATIONS_PER_PROCESS]


# Upper bounds for what a contract bump may change about how the evaluator is started. A larger value is a decision
# for a person to make, so the test fails until the bound here is raised on purpose.
STANDARD_ERROR_CAP_UPPER_BOUND_BYTES = 64 * 1024
KILL_GRACE_UPPER_BOUND_SECONDS = 2.0
# Every option the evaluator may be started with. Any other option, such as one that loads a bundle or imports data,
# would widen the sandbox.
SANDBOX_OPTIONS = (
    "--capabilities",
    "--data",
    "--input",
    "--format",
    "--strict-builtin-errors",
    "--fail",
    "--timeout",
)


def test_the_evaluator_is_started_inside_the_sandbox_whatever_the_contract_gives(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    evaluator.evaluate(*bundle, "ILT.A.X", [{}])
    argv = spawn["argv"]
    assert argv[1] == "eval"
    options = [argument for argument in argv[2:] if argument.startswith("-")]
    assert sorted(options) == sorted(SANDBOX_OPTIONS)
    for flag in ("--data", "--input", "--capabilities"):
        name = argv[argv.index(flag) + 1]
        assert name == Path(name).name
    assert STANDARD_ERROR_CAP_BYTES <= STANDARD_ERROR_CAP_UPPER_BOUND_BYTES
    assert KILL_GRACE_SECONDS <= KILL_GRACE_UPPER_BOUND_SECONDS
    assert spawn["max_stderr"] == STANDARD_ERROR_CAP_BYTES


def test_an_input_that_json_cannot_write_is_invalid_input(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    with pytest.raises(InvalidInputError, match="not JSON data"):
        evaluator.evaluate(*bundle, "ILT.A.X", [{"x": {1, 2}}])


def _reply_by_group(spawn: dict[str, Any], monkeypatch: pytest.MonkeyPatch, fail: Any) -> list[list[Any]]:
    """Answer each process by its inputs, and give the groups it was started with. ``fail`` says whether a group ends
    in an error of the policy."""
    groups: list[list[Any]] = []

    def reply(cwd: Path) -> None:
        group = json.loads((cwd / "ILT.A.X.input.json").read_text())["contexts"]
        groups.append(group)
        if fail(group):
            spawn["reply"] = completed(returncode=2, stdout=_errors("eval_conflict_error", "AKIA"))
        else:
            spawn["reply"] = completed(stdout=_stdout([[i, [ANSWER]] for i in range(len(group))]))

    monkeypatch.setattr(mod, "run", fake_runner(spawn, reply))
    return groups


def test_the_input_file_holds_each_inputs_canonical_bytes(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    evaluator.evaluate(*bundle, "ILT.A.X", [{"b": 1, "a": 2}])
    assert (evaluator.work_dir / "ILT.A.X.input.json").read_bytes() == b'{"contexts":[{"a":2,"b":1}]}'


def test_a_group_is_cut_by_the_size_of_its_inputs(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    groups = _reply_by_group(spawn, monkeypatch, lambda group: False)
    large = {"x": "a" * (INPUT_BYTES_PER_PROCESS // 2)}
    evaluator.evaluate(*bundle, "ILT.A.X", [large, large, {}])
    assert [len(group) for group in groups] == [1, 2]


def test_an_input_larger_than_a_group_is_an_input_error(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    with pytest.raises(InvalidInputError, match="larger than one evaluator process is given"):
        evaluator.evaluate(*bundle, "ILT.A.X", [{"x": "a" * INPUT_BYTES_PER_PROCESS}])
    assert "argv" not in spawn


def test_a_number_with_no_canonical_form_is_an_input_error_that_names_no_value(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str]
) -> None:
    with pytest.raises(InvalidInputError, match="no canonical JSON form") as raised:
        evaluator.evaluate(*bundle, "ILT.A.X", [{"x": 1e20}])
    assert "1e+20" not in str(raised.value) and "100000000000000000000" not in str(raised.value)


def test_a_group_one_input_can_have_failed_is_run_again_one_input_at_a_time(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    groups = _reply_by_group(spawn, monkeypatch, lambda group: {"bad": True} in group)
    answers = evaluator.evaluate(*bundle, "ILT.A.X", [{}, {"bad": True}, {}]).answers
    assert [len(group) for group in groups] == [3, 1, 1, 1]
    assert isinstance(answers[0], PolicyAnswer) and isinstance(answers[2], PolicyAnswer)
    assert isinstance(answers[1], EvaluatorFailure) and answers[1].reason == "policy_evaluation_error"
    assert "AKIA" not in str(answers[1].detail)


def test_the_module_is_checked_before_each_process_of_a_group_run_again(
    evaluator: OpaAssertionEvaluator, spawn: dict[str, Any], bundle: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    starts: list[int] = []

    def change_module(cwd: Path) -> None:
        starts.append(1)
        (cwd / "ILT.A.X.rego").write_bytes(MODULE_BYTES + b"x := 1\n")
        spawn["reply"] = completed(returncode=2, stdout=_errors("eval_conflict_error", "x"))

    monkeypatch.setattr(mod, "run", fake_runner(spawn, change_module))
    with pytest.raises(IntegrityError, match="changed after the CLI read it"):
        evaluator.evaluate(*bundle, "ILT.A.X", [{}, {}])
    assert starts == [1]


def test_a_policy_evaluation_error_is_worded_for_the_report() -> None:
    assert reason_sentence("policy_evaluation_error") == (
        "The Rego policy stopped with an error on this input, so it gave no answer."
    )
