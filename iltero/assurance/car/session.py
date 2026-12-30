"""What a replay needs from this machine: the evaluator, and a private place to work.

Replay re-runs a record's evaluations, so it needs the pinned evaluator and a
scratch directory outside the record, and it must clean up after itself.
The limits it runs under are not this machine's to choose: they come from
the record, once the record has been checked, so the evaluator is built
only when replay asks for it.
"""

from __future__ import annotations

from pathlib import Path

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.replay import ReplayReport, replay
from iltero.assurance.evaluation.evaluator import OpaAssertionEvaluator, Sandbox
from iltero.assurance.evaluation.opa_binary import resolve_opa
from iltero.assurance.evaluation.runner import Evaluator
from iltero.core.exceptions import EvaluatorError
from iltero.core.fs import resolve_scratch_dir
from iltero.core.scratch import scratch_run
from iltero.core.settings import IlteroSettings

SCRATCH_LABEL = "replay"


def replay_record(
    target: Path,
    *,
    scratch_dir: Path | None,
    allow_scratch_in_working_tree: bool,
    allow_different_evaluator: bool,
    signing_keys_source: SigningKeysSource,
) -> ReplayReport:
    """Replay the record at ``target`` under the pinned evaluator, with ``signing_keys_source`` giving the keys it
    checks against."""
    settings = IlteroSettings()
    resolved = resolve_scratch_dir(
        scratch_dir,
        settings.scratch_dir,
        workspace=Path.cwd(),
        allow_scratch_in_working_tree=allow_scratch_in_working_tree,
    )
    binary = resolve_opa(settings.opa_path)
    if binary is None:
        raise EvaluatorError(
            "There is no evaluator. Replay runs the record's evaluations again, so it requires the pinned evaluator."
        )
    with scratch_run(resolved, SCRATCH_LABEL) as scratch:

        def evaluator_for(sandbox: Sandbox) -> Evaluator:
            return OpaAssertionEvaluator(binary, sandbox, work_dir=scratch / "eval", base=resolved)

        return replay(
            target,
            evaluator_for,
            binary,
            work_dir=scratch / "bundle",
            base=resolved,
            allow_different_evaluator=allow_different_evaluator,
            signing_keys_source=signing_keys_source,
        )
