"""Regenerate the golden outputs from the fixtures; review the diff before committing it.

``golden_outputs`` is the one place that says how a golden file is produced;
the golden test reproduces it byte for byte. The run values every context
carries are fixed here, so the golden inputs are stable.
"""

from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path
from typing import Any

from iltero_schemas.ast import Assertion, parse
from iltero_schemas.change_types import IAC_CHANGE, evaluates_assertion
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.context_parts import OrganizationScope, Source
from iltero_schemas.models.common.reference_time import ReferenceTime

from iltero.assurance.context.builder import EvaluationRun, PlanEnvelope, plan_contexts, plan_envelope
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context.plan import plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from tests.conftest import FIXTURES, STARTER_FILES, TERRAFORM

# The golden files of the IaC change type sit beside this file.
GOLDEN = Path(__file__).resolve().parent
PLAN_FIXTURES = ("plan-create", "plan-move", "plan-shapes", "plan-shapes-targeted")
COMMIT = "c84e7a1" + "0" * 33
RUN = EvaluationRun("golden-run", IAC_CHANGE.name, "2026-09-21T12:00:00.000Z")
REFERENCE_TIME = ReferenceTime(value="2026-09-21T12:00:00.000Z", source="runner_clock")
# The golden inputs are those of a run whose pins say its environment is production.
SCOPE = OrganizationScope(environment={"name": "production", "production": True, "allowed_pipeline_definitions": []})
SOURCE = Source(vcs="git", commit={"sha": COMMIT}, ref={"type": "branch", "name": "main"})
UNIT = "root"
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _file_name(address: str) -> str:
    return _UNSAFE.sub("_", address).strip("_") + ".json"


def plan_assertions() -> list[Assertion]:
    """The starter assertions an IaC change evaluates at the plan stage, in id order."""
    parsed = [parse(path.read_text(encoding="utf-8")) for path in STARTER_FILES]
    return [
        assertion
        for assertion in parsed
        if Stage.PLAN in assertion.stages and evaluates_assertion(IAC_CHANGE.name, assertion)
    ]


def _context_outputs(name: str, envelope: PlanEnvelope, outputs: dict[Path, bytes]) -> None:
    directory = GOLDEN / "contexts" / name
    index: dict[str, Any] = {
        "resources": [entry.index_entry() for entry in envelope.index.entries],
        "subjects": [entry.id for entry in envelope.index.subjects],
        "removed": [entry.id for entry in envelope.index.removed],
        "excluded": [excluded.as_dict() for excluded in envelope.index.excluded],
        "context_digest": envelope.facts.context_digest,
    }
    outputs[directory / "index.json"] = _bytes(index)
    for assertion in plan_assertions():
        for context in plan_contexts(assertion, envelope):
            path = directory / assertion.id / _file_name(context.subject.name)
            if path in outputs:
                raise ValueError(f"two subjects map to the golden file {path.name}")
            outputs[path] = _bytes({"input_digest": context.digest, "context": context.document})


@cache
def golden_outputs() -> dict[Path, bytes]:
    """Every golden file and the bytes it must hold: the redacted facts, their report, the redacted raw plan,
    the plan's index and every context the starter assertions get."""
    outputs: dict[Path, bytes] = {}
    policy = policy_from_config(None)
    for name in PLAN_FIXTURES:
        outcome = load_plan(FIXTURES / "iac" / "terraform" / f"{name}.json")
        facts = plan_facts(outcome, TERRAFORM, policy, digests=TOOL_RUN_DIGESTS, saved_plan=None)
        outputs[GOLDEN / "terraform" / f"{name}.observation.json"] = _bytes(facts.observation.tree)
        outputs[GOLDEN / "terraform" / f"{name}.redaction.json"] = _bytes(facts.observation.report.as_dict())
        outputs[GOLDEN / "terraform" / f"{name}.artifact.json"] = _bytes(facts.kept_copy.tree)
        outputs[GOLDEN / "terraform" / f"{name}.artifact-redaction.json"] = _bytes(facts.kept_copy.report.as_dict())
        envelope = plan_envelope(
            facts, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=()
        )
        _context_outputs(name, envelope, outputs)
    return outputs


def main() -> None:
    for path, data in golden_outputs().items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


if __name__ == "__main__":
    main()
