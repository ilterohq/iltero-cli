"""An evaluation input is for the evaluation that names it, and holds nothing the redaction policy would hide."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Target
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.input_event_ties import ANOTHER_SUBJECT
from iltero_schemas.redaction.common.apply import redacted_marker
from iltero_schemas.redaction.iac.evaluation_inputs import evaluation_input_redaction_problems
from iltero_schemas.vectors.paths import VECTORS
from pydantic import TypeAdapter

from iltero.assurance.car.kept_inputs import input_problems
from iltero.assurance.context.builder import plan_contexts, plan_envelope
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context.plan import plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.config.schema import RedactionConfig
from tests.conftest import TERRAFORM
from tests.golden.iac.refresh import REFERENCE_TIME, RUN, SCOPE, SOURCE, UNIT
from tests.unit.assurance.context.test_builder import _assertion

PLAN = Path(__file__).resolve().parents[3] / "fixtures" / "iac" / "terraform" / "apply" / "change.plan.json"
RECORD = VECTORS / "records" / "iac" / "local_run.json"
IMPORTED = _assertion(
    "  stage: plan\n  target: {kind: resource, resources: [{tool: terraform, "
    "provider: random, resource_types: [random_id]}]}\n"
    "  assert: {path: resource.after.byte_length, equal: 4}\n",
    "T.IAC.RESOURCE.RANDOM.ID.A",
)
# The plan leaves out a resource that creates nothing outside the tool, unless a rule of the stage names its type.
NAMING = SimpleNamespace(
    declared_target=TypeAdapter(Target).validate_python(
        {
            "kind": "resource",
            "resources": [{"tool": "terraform", "provider": "random", "resource_types": ["random_id"]}],
        }
    )
)
HIDDEN = RedactionConfig(additional_paths=["tenant_key"], exempt_paths=[])


def _input(tmp_path: Path) -> dict[str, Any]:
    """The input built for the imported resource of a plan whose import identity holds a value the project hides."""
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    for change in plan["resource_changes"]:
        if "importing" in change["change"]:
            change["change"]["importing"]["identity"] = {"tenant_key": "tenant-4411"}
    given = tmp_path / "plan.json"
    given.write_text(json.dumps(plan), encoding="utf-8")
    facts = plan_facts(
        load_plan(given), TERRAFORM, policy_from_config(HIDDEN), digests=TOOL_RUN_DIGESTS, saved_plan=None
    )
    envelope = plan_envelope(
        facts, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=(NAMING,)
    )
    (context,) = [each for each in plan_contexts(IMPORTED, envelope) if each.subject.name == "random_id.imported"]
    return context.document


def _record_naming(data: bytes, **subject: Any) -> CAR:
    """A record whose one evaluation is the one the input ``data`` is for, under the project's redaction policy.
    ``subject`` replaces fields of the evaluation's subject."""
    car = CAR.model_validate(json.loads(RECORD.read_bytes()))
    event = car.events_if_listed[0]
    context = AssuranceContext.model_validate_json(data)
    assert context.subject is not None
    named = event.subject.model_copy(update={**dict(context.subject), **subject})
    assertion = event.assertion.model_copy(update=dict(context.evaluation.assertion))
    provenance = event.provenance.model_copy(update={"input_digest": digest(data), "scanner_checks": None})
    return car.model_copy(
        update={
            "events": [event.model_copy(update={"provenance": provenance, "subject": named, "assertion": assertion})],
            "redaction_policy": policy_from_config(HIDDEN).document(),
        }
    )


def test_a_new_input_holds_nothing_the_policy_would_hide_its_import_identity_included(tmp_path: Path) -> None:
    document = _input(tmp_path)
    identity = document["resource"]["tool_data"]["importing"]["identity"]
    assert identity == {"tenant_key": redacted_marker("configured_path", "tenant-4411")}
    car = _record_naming(canonical_bytes(document))
    assert evaluation_input_redaction_problems(car.redaction_policy, document).count == 0
    assert input_problems(car, {digest(canonical_bytes(document)): canonical_bytes(document)}) == []


def test_a_reader_finds_an_input_that_holds_a_value_the_policy_hides(tmp_path: Path) -> None:
    document = _input(tmp_path)
    document["resource"]["tool_data"]["importing"]["identity"] = {"tenant_key": "tenant-4411"}
    data = canonical_bytes(document)
    ((where, what),) = input_problems(_record_naming(data), {digest(data): data})
    assert where == "events.0.provenance.input_digest"
    assert "resource.tool_data.importing.identity.tenant_key" in what and "tenant-4411" not in what


def test_a_reader_finds_an_input_about_another_subject_than_the_evaluation_s(tmp_path: Path) -> None:
    data = canonical_bytes(_input(tmp_path))
    car = _record_naming(data, key="sha256:" + "0" * 64)
    assert input_problems(car, {digest(data): data}) == [("events.0.provenance.input_digest", ANOTHER_SUBJECT)]


def test_an_input_that_cannot_be_read_is_left_to_the_contract_s_own_check(tmp_path: Path) -> None:
    data = canonical_bytes(_input(tmp_path))
    assert input_problems(_record_naming(data), {}) == []
    assert input_problems(_record_naming(data), {digest(data): data + b" "}) == []


def test_every_evaluation_that_names_a_wrong_input_is_reported(tmp_path: Path) -> None:
    data = canonical_bytes(_input(tmp_path))
    car = _record_naming(data, key="sha256:" + "0" * 64)
    twice = car.model_copy(update={"events": [*car.events_if_listed] * 2})
    found = input_problems(twice, {digest(data): data})
    assert [where for where, _ in found] == ["events.0.provenance.input_digest", "events.1.provenance.input_digest"]
