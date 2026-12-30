"""Run compiled assertions under the pinned evaluator, inside a sandbox.

The evaluator is given one module, never the whole bundle. The module is read
out of the packed bundle whose digest the record carries, after the bundle's
digest is checked, and is written to the work directory. That file is digested
again right before every start. The evaluator is asked one fixed query, built
from the assertion id: evaluate the module once per input, each with the same
answer it would get alone. Each input is handed over as its canonical JSON, the
bytes its digest names. The contract cuts the inputs into groups bounded by
their number and their size, one process for each group, so the cap on what the
process may print is the honest sum of what in-contract answers can take, never
a limit an honest run can hit.

It runs with a minimal environment, the capabilities allowlist, a wall-clock
timeout, a memory limit where the platform enforces one, and the output cap.
Every way a run can go wrong has a name a record can carry: timed out, out
of memory, printed too much, stopped with an error of the policy, crashed, or
answered outside its contract. It applies to every input of the group that was
running. When it is a failure one input can cause for the whole group, the
group is run again with one process for each input, and those answers take its
place. Nothing is trimmed or guessed, and every answer is tied to the input it
came from by position.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, TypeAlias

from iltero_schemas.bundle.check import MAX_MEMBERS, MAX_UNPACKED_BYTES
from iltero_schemas.canonical import DIGEST_PREFIX, CanonicalizationError, canonical_bytes
from iltero_schemas.models.common.event_reasons import MAX_TIMEOUT_SECONDS
from iltero_schemas.opa import (
    ANSWER_BUDGET_BYTES,
    CAPABILITIES_DIGEST,
    EVALUATIONS_PER_PROCESS,
    EVALUATOR_MEMORY_MIN_BYTES,
    EVALUATOR_TIMEOUT_MIN_SECONDS,
    INPUT_BYTES_PER_PROCESS,
    INPUT_LARGER_THAN_A_GROUP,
    KILL_GRACE_SECONDS,
    NO_MEMORY_LIMIT_KIND,
    STANDARD_ERROR_CAP_BYTES,
    EvaluatorFailure,
    PolicyAnswer,
    answers_from_output,
    evaluation_groups,
    evaluator_arguments,
    evaluator_query,
    group_input_bytes,
    needs_a_process_for_each_input,
    process_failure,
    process_output_limit_bytes,
)

from iltero.assurance.context.canonical_form import NO_CANONICAL_FORM
from iltero.assurance.evaluation.capabilities import write_capabilities
from iltero.assurance.evaluation.opa_binary import OpaBinary, host_platform
from iltero.core.archive import read_member
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError, UsageError
from iltero.core.fs import atomic_write_private, secure_mkdir, sha256_of
from iltero.core.subprocess import MEMORY_LIMIT_KIND, memory_limit_enforceable, minimal_env, run


@dataclass(frozen=True)
class Sandbox:
    """The limits every evaluation runs under."""

    timeout_seconds: float
    memory_bytes: int | None

    def __post_init__(self) -> None:
        if not EVALUATOR_TIMEOUT_MIN_SECONDS <= self.timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise UsageError(
                f"The evaluator timeout must be between {EVALUATOR_TIMEOUT_MIN_SECONDS} and {MAX_TIMEOUT_SECONDS} "
                "seconds."
            )
        if self.memory_bytes is not None and self.memory_bytes < EVALUATOR_MEMORY_MIN_BYTES:
            raise UsageError(f"The evaluator memory limit must be at least {EVALUATOR_MEMORY_MIN_BYTES} bytes.")


Answer: TypeAlias = PolicyAnswer | EvaluatorFailure


@dataclass(frozen=True)
class Evaluation:
    """One answer per input, in input order, and the limits that were in force."""

    answers: list[Answer]
    limits: dict[str, Any]


# The bytes in one mebibyte (MiB), to state the evaluator's memory floor in the unit people read.
_MEBIBYTE: Final = 1024 * 1024


def host_memory_limit_problem(limit_bytes: int) -> str:
    """The sentence for a host whose memory limit is lower than the evaluator needs."""
    least = f"{EVALUATOR_MEMORY_MIN_BYTES // _MEBIBYTE} MiB"
    return (
        f"This host limits the evaluator to {limit_bytes} bytes of memory, and the evaluator requires at least "
        f"{EVALUATOR_MEMORY_MIN_BYTES} bytes ({least}). Raise the host's data-segment hard limit (ulimit -Hd) "
        f"to at least {least}."
    )


def _input_bytes(assertion_id: str, context: Any) -> bytes:
    """The canonical JSON of one input. The refusal names no value of the input."""
    try:
        return canonical_bytes(context)
    except (CanonicalizationError, TypeError, ValueError):
        raise InvalidInputError(f"An evaluation input for {assertion_id} {NO_CANONICAL_FORM}.") from None


class OpaAssertionEvaluator:
    """The only implementation: the pinned ``opa`` binary under the sandbox."""

    def __init__(self, binary: OpaBinary, sandbox: Sandbox, *, work_dir: Path, base: Path) -> None:
        self.binary = binary
        self.sandbox = sandbox
        self.work_dir = work_dir
        secure_mkdir(work_dir, base=base)
        self.capabilities = write_capabilities(work_dir)

    def evaluate(self, bundle: Path, bundle_digest: str, assertion_id: str, contexts: Sequence[Any]) -> Evaluation:
        """Evaluate ``assertion_id`` from the packed ``bundle`` once per context.

        Only the assertion's own module is read out of the bundle. A bundle that does not hold it is an integrity
        failure.
        """
        query = evaluator_query(assertion_id)
        module_file = self.work_dir / f"{assertion_id}.rego"
        if not bundle_digest.startswith(DIGEST_PREFIX):
            raise IntegrityError(f"The bundle digest {bundle_digest[:20]!r} does not start with {DIGEST_PREFIX!r}.")
        # The member cap relies on how ``opa build`` writes a bundle: the modules, ``/data.json`` and ``/.manifest``.
        source = read_member(
            bundle,
            expected_sha256=bundle_digest.removeprefix(DIGEST_PREFIX),
            name=module_file.name,
            max_bytes=MAX_UNPACKED_BYTES,
            max_members=MAX_MEMBERS,
        )
        module_digest = hashlib.sha256(source).hexdigest()
        atomic_write_private(module_file, source, durable=False)
        inputs = [_input_bytes(assertion_id, context) for context in contexts]
        try:
            groups = evaluation_groups([len(each) for each in inputs])
        except ValueError:
            raise InvalidInputError(f"{assertion_id}: {INPUT_LARGER_THAN_A_GROUP}") from None
        answers: list[Answer] = []
        applied_memory: int | None = self.sandbox.memory_bytes

        def process(group: list[bytes]) -> list[Answer]:
            nonlocal applied_memory
            self._check_module(module_file, module_digest)
            found, applied_memory = self._run(module_file, assertion_id, query, group)
            self._require_memory_floor(applied_memory)
            return found

        for group in groups:
            members = inputs[group.start : group.stop]
            found = process(members)
            if needs_a_process_for_each_input(found):
                # One input can have failed the whole group, so each is asked alone, once.
                found = [answer for member in members for answer in process([member])]
            answers.extend(found)
        return Evaluation(answers, self._limits(applied_memory))

    def configured_limits(self) -> dict[str, Any]:
        """The limits as configured, for a record of an evaluation that ran no process: nothing was enforced."""
        return self._limits(None)

    def _check_module(self, module_file: Path, module_digest: str) -> None:
        """Refuse to start the evaluator when the module on disk is not the bytes that were read from the bundle."""
        try:
            actual = sha256_of(module_file)
        except InvalidInputError as exc:
            raise IntegrityError(
                f"The CLI cannot read back the policy module {module_file.name}, so it does not evaluate."
            ) from exc
        if actual != module_digest:
            raise IntegrityError(
                f"The policy module {module_file.name} changed after the CLI read it, so the CLI does not evaluate it."
            )

    def _run(
        self, module_file: Path, assertion_id: str, query: str, group: list[bytes]
    ) -> tuple[list[Answer], int | None]:
        input_file = self.work_dir / f"{assertion_id}.input.json"
        atomic_write_private(input_file, group_input_bytes(group), durable=False)
        output_cap = process_output_limit_bytes(len(group))
        argv = evaluator_arguments(
            binary=str(self.binary.path),
            capabilities_file=self.capabilities.name,
            module_file=module_file.name,
            input_file=input_file.name,
            timeout_seconds=self.sandbox.timeout_seconds,
            query=query,
        )
        completed = run(
            argv,
            env=minimal_env(home=self.work_dir, tmp=self.work_dir),
            cwd=self.work_dir,
            timeout_seconds=self.sandbox.timeout_seconds + KILL_GRACE_SECONDS,
            mem_bytes=self.sandbox.memory_bytes,
            max_stdout=output_cap,
            max_stderr=STANDARD_ERROR_CAP_BYTES,
            expected_sha256=self.binary.sha256,
        )
        failure = process_failure(
            exit_code=completed.returncode,
            ending_signal=completed.signal,
            standard_error=completed.stderr,
            standard_output=completed.stdout,
            timed_out=completed.timed_out,
            printed_past_the_cap=completed.overflowed,
            output_cap_bytes=output_cap,
            timeout_seconds=self.sandbox.timeout_seconds,
            memory_limit_applied=completed.memory_limit_bytes is not None,
        )
        if failure is not None:
            return [failure] * len(group), completed.memory_limit_bytes
        return answers_from_output(completed.stdout, len(group)), completed.memory_limit_bytes

    def _require_memory_floor(self, applied_memory: int | None) -> None:
        """Stop at the first group when the host caps the evaluator's memory below what it needs.

        The evaluator needs at least ``EVALUATOR_MEMORY_MIN_BYTES``. A record of a run the server opened may not name
        less, and the CLI applies the same floor to every run.
        """
        if applied_memory is not None and memory_limit_enforceable() and applied_memory < EVALUATOR_MEMORY_MIN_BYTES:
            raise EvaluatorError(host_memory_limit_problem(applied_memory))

    def _limits(self, applied_memory: int | None) -> dict[str, Any]:
        """What was in force, recorded so a replay applies the same."""
        enforced = applied_memory is not None and memory_limit_enforceable()
        return {
            "timeout_seconds": self.sandbox.timeout_seconds,
            "memory_limit": {
                "bytes": applied_memory if enforced else self.sandbox.memory_bytes,
                "enforced": enforced,
                "kind": MEMORY_LIMIT_KIND if enforced else NO_MEMORY_LIMIT_KIND,
            },
            "max_output_bytes": ANSWER_BUDGET_BYTES,
            "evaluations_per_process": EVALUATIONS_PER_PROCESS,
            "input_bytes_per_process": INPUT_BYTES_PER_PROCESS,
            "capabilities_digest": CAPABILITIES_DIGEST,
            "platform": host_platform(),
        }
