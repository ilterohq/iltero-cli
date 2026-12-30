"""What the tests of the section on failed results outside the unit's resources share: the sample's resources, and the
ways to serve it other observations or damage one of its files."""

from __future__ import annotations

import copy
import dataclasses
from collections.abc import Callable
from typing import Any

import pytest
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.iac.scanner_observations import ScannerObservations

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.iac.runtime import unmatched as unmatched_module
from iltero.assurance.iac.runtime.kept_files import ReadingFiles, reading_files

# Account numbers and ARNs are written in pieces so that no real-looking value is committed.
ACCOUNT = "1111" + "2222" + "3333"
OTHER_ACCOUNT = "4444" + "5555" + "6666"


def _arn(name: str) -> str:
    return ":".join(["arn", "aws", "rds", "us-east-1", ACCOUNT, "db", name])


# The sample's resource that matched no unit, and the one that resolves to the unit.
UNMATCHED = _arn("runtime-check-vector-unmanaged")
IN_THE_UNIT = _arn("runtime-check-vector-fails")


def _change(record: Record) -> IacRuntimeCheck:
    assert isinstance(record.car.change, IacRuntimeCheck)
    return record.car.change


def _result(rule: str, arn: str, decision: str) -> dict[str, Any]:
    return {
        "rule_id": rule,
        "tool_status": decision.upper(),
        "decision": decision,
        "suppressed": False,
        "input_kind": "deployed_resources",
        "scanner_address": arn,
        "plan_address": None,
        "unresolved_reason": None,
        "connected_scanner_address": None,
        "connected_plan_address": None,
        "evaluated_keys": [],
    }


def _observed(record: Record, edit: Callable[[dict[str, Any]], None]) -> list[ScannerObservations]:
    """The sample's observations, edited by ``edit``."""
    (found,) = reading_files(record, _change(record)).observations or []
    document = copy.deepcopy(found.model_dump(mode="json", by_alias=True))
    edit(document)
    return [ScannerObservations.model_validate(document)]


def _serve(monkeypatch: pytest.MonkeyPatch, observations: list[ScannerObservations] | None = None, **kept: Any) -> None:
    """Make the section read ``observations``, and the other kept files named in ``kept``, in place of the record's."""
    real = unmatched_module.reading_files

    def read(record: Record, change: IacRuntimeCheck) -> ReadingFiles:
        found = real(record, change)
        return dataclasses.replace(found, observations=observations or found.observations, **kept)

    monkeypatch.setattr(unmatched_module, "reading_files", read)


def _fail_unmatched(document: dict[str, Any]) -> None:
    for each in document["results"]:
        if each["scanner_address"] == UNMATCHED:
            each["decision"], each["tool_status"] = "fail", "FAIL"


def _damage(record: Record, relative: str, how: str) -> None:
    path = record.root / relative
    if how == "missing":
        path.unlink()
    elif how == "garbage":
        path.write_bytes(b"{not json")
    else:
        # Another document with a valid shape and another digest.
        path.write_bytes(path.read_bytes() + b"\n")
