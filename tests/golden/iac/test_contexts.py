"""The real plan fixtures yield exactly the golden index and contexts; each context is what the contract says."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.canonical import canonical_bytes, digest_of
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.profiles import profile_for

from iltero.assurance.context.subjects import named_in
from tests.golden.iac.refresh import GOLDEN, golden_outputs

CONTEXTS = GOLDEN / "contexts"
OUTPUTS = {path: data for path, data in golden_outputs().items() if path.is_relative_to(CONTEXTS)}
CONTEXT_FILES = sorted(path for path in OUTPUTS if path.name != "index.json")


@pytest.mark.parametrize("path", sorted(OUTPUTS), ids=lambda path: str(path.relative_to(CONTEXTS)))
def test_the_golden_file_is_reproduced_byte_for_byte(path: Path) -> None:
    assert path.read_bytes() == OUTPUTS[path], f"{path.name} is out of date; run tests/golden/iac/refresh.py"


def test_every_golden_context_file_is_produced_and_nothing_else() -> None:
    assert sorted(CONTEXTS.rglob("*.json")) == sorted(OUTPUTS)


@pytest.mark.parametrize("path", CONTEXT_FILES, ids=lambda path: str(path.relative_to(CONTEXTS)))
def test_each_golden_context_meets_the_contract_and_names_its_digest(path: Path) -> None:
    golden = json.loads(path.read_text(encoding="utf-8"))
    context = golden["context"]
    written = AssuranceContext.model_validate(context).model_dump(mode="json", by_alias=True)
    assert canonical_bytes(written) == canonical_bytes(context)
    present = {part for part, value in context.items() if value is not None}
    assert present == {"apiVersion", "kind"} | profile_for(IAC_CHANGE.name, Stage.PLAN, TargetKind.RESOURCE).roots
    assert golden["input_digest"] == digest_of(context)
    assert context["evaluation"]["assertion"]["id"] == path.parent.name
    assert named_in(context["subject"]) == context["resource"]["id"]


def test_the_index_says_what_was_left_out_and_why() -> None:
    shapes = json.loads((CONTEXTS / "plan-shapes" / "index.json").read_text(encoding="utf-8"))
    assert shapes["excluded"][0] == {"id": "data.aws_iam_policy_document.d", "plan_index": 0, "reason": "not_managed"}
    # Every other resource left out is a terraform_data its configuration declares with no provisioner.
    assert {entry["reason"] for entry in shapes["excluded"][1:]} == {"makes_no_outside_object"}
    assert shapes["removed"] == ["terraform_data.gone"]
    assert "terraform_data.gone" not in shapes["subjects"]
    assert any(entry["id"] == "terraform_data.gone" for entry in shapes["resources"])
    move = json.loads((CONTEXTS / "plan-move" / "index.json").read_text(encoding="utf-8"))
    assert move["removed"] == ["terraform_data.kept_outside", "terraform_data.retired"]
    # The ones that stay are those the plan removes from the configuration, which declares them no more.
    assert [entry["plan_index"] for entry in move["excluded"]] == [1, 3, 4, 5, 6]


def test_a_golden_context_carries_markers_not_values() -> None:
    path = CONTEXTS / "plan-create" / "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED" / "aws_db_instance.payments.json"
    resource = json.loads(path.read_text(encoding="utf-8"))["context"]["resource"]
    assert resource["after"]["password"]["__redacted"] is True
    assert resource["after"]["kms_key_id"]["__unknown"] is True
    assert resource["after"]["storage_encrypted"] is True
