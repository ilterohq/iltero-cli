"""Subjects are keyed by the digest of their kind and their local identity, which is scoped to the unit only."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import TargetKind
from iltero_schemas.models.common.event import EventSubject
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.vectors import VECTORS

from iltero.assurance.context.subjects import (
    SubjectRef,
    named_in,
    recorded_name,
    resource_identity,
    subject_block,
    subject_ref,
    unit_subject_identity,
)
from iltero.assurance.iac.tools import IAC_TOOLS

# The contract's published keys: what every consumer must compute for each subject.
_KEYS: list[dict[str, Any]] = json.loads((Path(str(VECTORS)) / "subjects" / "keys.json").read_text("utf-8"))


def test_a_resource_identity_is_its_address_scoped_by_its_unit_alone() -> None:
    identity = resource_identity("terraform_address", "aws_db_instance.payments", unit="root")
    assert identity.model_dump(mode="json") == {
        "scheme": "terraform_address",
        "value": "aws_db_instance.payments",
        "scope": {"unit": "root"},
    }


def test_a_change_or_deployment_is_named_by_its_unit_with_no_scope() -> None:
    assert unit_subject_identity("network") == Identity(scheme="iltero_unit", value="network", scope=None)


def _vector_identity(written: dict[str, Any]) -> Identity:
    """An identity as the vector writes it. A value given in parts is joined with ":"."""
    fields = {name: value for name, value in written.items() if name != "value_parts"}
    if "value_parts" in written:
        assert "value" not in written
        fields["value"] = ":".join(written["value_parts"])
    return Identity.model_validate(fields)


@pytest.mark.parametrize("case", _KEYS, ids=[case["name"] for case in _KEYS])
def test_the_key_is_the_contracts_own(case: dict[str, Any]) -> None:
    kind = TargetKind(case["kind"])
    identities = [_vector_identity(identity) for identity in case["identities"]]
    assert subject_ref(kind, identities).key == case["key"]


def test_a_cloud_identity_beside_the_address_does_not_change_the_key() -> None:
    address = resource_identity("terraform_address", "aws_s3_bucket.logs", unit="root")
    cloud = Identity(scheme="aws_arn", value="cloud-id-not-real", scope=None)
    ref = subject_ref(TargetKind.RESOURCE, [cloud, address])
    assert ref == subject_ref(TargetKind.RESOURCE, [address])
    assert ref.name == "aws_s3_bucket.logs"


def test_the_subject_block_carries_the_key_every_identity_and_the_authority() -> None:
    identity = resource_identity("terraform_address", "aws_s3_bucket.logs", unit="root")
    block = subject_block(subject_ref(TargetKind.RESOURCE, [identity]), [identity])
    assert block == {
        "kind": "resource",
        "key": subject_ref(TargetKind.RESOURCE, [identity]).key,
        "identities": [{"scheme": "terraform_address", "value": "aws_s3_bucket.logs", "scope": {"unit": "root"}}],
    }


def test_a_subject_ref_is_echoed_as_kind_and_key_only() -> None:
    ref = SubjectRef(TargetKind.DEPLOYMENT, "sha256:" + "a" * 64, "root")
    assert ref.as_dict() == {"kind": "deployment", "key": "sha256:" + "a" * 64}


def test_a_recorded_subject_is_read_back_by_its_local_name() -> None:
    unit = [unit_subject_identity("root")]
    block = subject_block(subject_ref(TargetKind.DEPLOYMENT, unit), unit)
    assert named_in(block) == "root"
    assert recorded_name(EventSubject.model_validate(block)) == "root"


def test_a_recorded_subject_with_no_key_has_no_name() -> None:
    assert named_in({"kind": "resource", "key": None, "identities": []}) is None


def test_every_iac_tool_scheme_names_a_resource_subject() -> None:
    """The address schemes come from the IaC tool registry, so a new tool's addresses name subjects too."""
    for tool in IAC_TOOLS.values():
        identity = resource_identity(tool.subject_scheme, "a.b", unit="root")
        assert subject_ref(TargetKind.RESOURCE, [identity]).name == "a.b"
