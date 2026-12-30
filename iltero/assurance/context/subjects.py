"""Subjects: what an evaluation is about, and how it is named.

A subject has a list of identities. Each identity is an external name, with
the scheme it is written in and the scope the name is unique in. At the plan
stage the only identity is the resource's address in the IaC tool's plan,
unique within the unit it was planned in. A change or a deployment is named
by its unit. A cloud identity (an ARN) is read only at runtime, beside the
local identity.

The subject's key is the digest of its kind and its one local identity, by
the contract's rule. Events and coverage count subjects by that key. A cloud
identity never changes the key.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from iltero_schemas.models.common.assertion import TargetKind
from iltero_schemas.models.common.event import EventSubject
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.subjects import local_identity, subject_key
from iltero_schemas.models.common.vocabulary import SCHEME_UNIT


@dataclass(frozen=True)
class SubjectRef:
    """How a result names its subject: its kind, its key, and the local name a person reads."""

    kind: TargetKind
    key: str
    # The value of the subject's local identity: a resource's address, or a unit's name.
    name: str

    def as_dict(self) -> dict[str, str]:
        return {"kind": self.kind.value, "key": self.key}


def resource_identity(scheme: str, address: str, *, unit: str) -> Identity:
    """The identity a resource's address gives it: the address in ``scheme``, unique within its unit.

    ``scheme`` is the subject scheme of the IaC tool that wrote the plan.
    """
    return Identity(scheme=scheme, value=address, scope={"unit": unit})


def unit_subject_identity(unit: str) -> Identity:
    """The identity of a subject that is a whole unit, such as its change or its deployment: the unit's name."""
    return Identity(scheme=SCHEME_UNIT, value=unit, scope=None)


def subject_ref(kind: TargetKind, identities: list[Identity]) -> SubjectRef:
    """The subject's key and local name, from its identities by the contract's rule."""
    return SubjectRef(kind, subject_key(kind.value, identities), local_identity(kind.value, identities).value)


def recorded_name(subject: EventSubject) -> str | None:
    """The local name of a recorded subject: a resource's address or a unit's name. ``None`` when it has no key."""
    return None if subject.key is None else local_identity(subject.kind.value, subject.identities).value


def named_in(subject: Mapping[str, Any]) -> str | None:
    """The local name of a subject as an event document the CLI built writes it. ``None`` when it has no key."""
    return recorded_name(EventSubject.model_validate(subject))


def subject_block(ref: SubjectRef, identities: list[Identity]) -> dict[str, Any]:
    """The ``subject`` part of a context, for the subject ``ref`` names by its ``identities``."""
    return {
        "kind": ref.kind.value,
        "key": ref.key,
        "identities": [identity.model_dump(mode="json") for identity in identities],
    }
