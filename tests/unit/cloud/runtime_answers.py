"""The server's answers to a runtime check: its token answer, and the applied identities documents it serves."""

from __future__ import annotations

import copy
import json
from typing import Any

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.vectors.paths import VECTORS

from tests.unit.cloud.signing import MAPPING_DESCRIPTOR, pinned_mapping, pinned_terms

RECORD_TIME = "2026-09-16T17:00:00Z"
_BINDING_RUN = "7c1d0b7e-52a4-4a39-8d4e-0b8d7b3f9a11"


def identities_document(unit: str, **changes: Any) -> dict[str, Any]:
    """A resource identities document of ``unit``, from the contract's vector, with ``changes`` at the top level."""
    path = str(VECTORS.joinpath("identities", "resource_identities.json"))
    with open(path, "rb") as file:
        document: dict[str, Any] = json.load(file)
    document["unit"] = unit
    return {**document, **changes}


def identities_bytes(unit: str, **changes: Any) -> bytes:
    """The bytes the server serves for that document: its canonical JSON."""
    return canonical_bytes(identities_document(unit, **changes))


def entry(unit: str, served: bytes) -> dict[str, Any]:
    """The run settings' entry for ``unit``, naming ``served`` by its digest."""
    return {
        "unit": unit,
        "digest": digest(served),
        "bound_by_run": _BINDING_RUN,
        "bound_at": RECORD_TIME,
        "withheld_addresses": [],
        "later_apply_without_a_document": None,
    }


def runtime_terms(*entries: dict[str, Any], **settings: Any) -> dict[str, Any]:
    """The terms of a runtime check run that serves ``entries``, with ``settings`` applied to its run settings."""
    terms: dict[str, Any] = copy.deepcopy(pinned_terms().model_dump(mode="json", by_alias=True))
    terms["stage"] = "runtime"
    terms["run_settings"] |= {
        "type": "runtime_check",
        "expected_stages": ["runtime"],
        "scanner_pin_digest": None,
        "scanner_requirements": [],
        "checks_enforced_in_advisory_mode": [],
        "exceptions_approved_by_the_run_starter": None,
        "change_author_approvals": None,
        "scanner_check_mapping": pinned_mapping(MAPPING_DESCRIPTOR),
        "applied_identities": list(entries),
        **settings,
    }
    return terms
