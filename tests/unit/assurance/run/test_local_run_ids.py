"""The run id of every sample record of a local run is the id the CLI derives from that record's own inputs.

A local run has no server to issue its id, so it is derived: checking the same inputs again gives the same id. The
contract defines the rule for an infrastructure change and for a runtime check. The CLI has its own rule for an image
build and an image deployment. This test holds the shipped sample records to these rules. A sample record left with an
id from older inputs fails here.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import (
    digest_of,
    local_iac_change_run_id,
    local_run_id,
    local_runtime_check_run_id,
    required_assertion_digest,
)
from iltero_schemas.vectors import HAND_MADE_RECORDS, kept_files_of
from iltero_schemas.vectors.paths import VECTORS

_RECORDS = Path(str(VECTORS)) / "records"

# Activities whose sample record's run id is a fixed value, not one the CLI derives from the run's inputs.
_NOT_WRITTEN_BY_THE_CLI = frozenset({"external_image_scan"})


def _assertions(name: str, record: dict[str, Any], stage: str) -> str:
    """The digest of the assertions the stage compiled, from the list the record kept."""
    index = json.loads(kept_files_of(name)[record["stages"][stage]["assertions"]["index"]])
    return required_assertion_digest(
        (each["id"], each["version"], each["document_digest"]) for each in index["assertions"]
    )


def _iac_run_id(name: str, record: dict[str, Any]) -> str:
    """The id the contract gives a run from the plan its first stage checked."""
    return local_iac_change_run_id(record["change"]["plan"]["digest"])


def _image_build_run_id(name: str, record: dict[str, Any]) -> str:
    return local_run_id(_image_build_key(name, record))


def _image_build_key(name: str, record: dict[str, Any]) -> str:
    return digest_of(
        {
            "image": record["change"]["image"]["digest"],
            "commit": record["subject"]["source"]["commit"]["sha"],
            "assertions": _assertions(name, record, "plan"),
        }
    )


def _image_deploy_run_id(name: str, record: dict[str, Any]) -> str:
    return local_run_id(_image_deploy_key(name, record))


def _image_deploy_key(name: str, record: dict[str, Any]) -> str:
    return digest_of(
        {
            "image": record["change"]["image"]["digest"],
            "environment": record["subject"]["environment"]["name"],
            "commit": record["subject"]["source"]["commit"]["sha"],
            "assertions": _assertions(name, record, "pre_deploy"),
        }
    )


def _runtime_check_run_id(name: str, record: dict[str, Any]) -> str:
    """The id the contract gives a run from its first runtime check: its reading, environment, commit, assertions,
    scanner check mappings and the time of its stage."""
    stage = record["stages"]["runtime"]
    mappings = [entry["digest"] for entry in record["evidence_refs"] if entry["ref_id"].endswith("mapping.json")]
    return local_runtime_check_run_id(
        reading_digest=stage["redaction"]["input"]["digest"],
        environment=record["subject"]["environment"]["name"],
        commit=record["subject"]["source"]["commit"]["sha"],
        assertions_digest=_assertions(name, record, "runtime"),
        scanner_check_mapping_digests=mappings,
        observed_at=stage["observed_at"],
    )


_RUN_IDS: dict[str, Callable[[str, dict[str, Any]], str]] = {
    "iac_change": _iac_run_id,
    "image_build": _image_build_run_id,
    "image_deploy": _image_deploy_run_id,
    "iac_runtime_check": _runtime_check_run_id,
}


def _local_records() -> list[tuple[str, dict[str, Any]]]:
    records = []
    for path in sorted(_RECORDS.rglob("*.json")):
        name = path.relative_to(_RECORDS).as_posix()
        if path.name == "digests.json" or name in HAND_MADE_RECORDS:
            continue
        record = json.loads(path.read_text(encoding="utf-8"))
        if record["run"]["opened_by"] == "local":
            records.append((name, record))
    return records


_LOCAL_RECORDS = _local_records()


def test_every_local_record_has_an_activity_with_a_known_run_id_rule() -> None:
    activities = {record["change"]["activity"] for _, record in _LOCAL_RECORDS}
    assert activities - _NOT_WRITTEN_BY_THE_CLI - set(_RUN_IDS) == set()
    assert set(_RUN_IDS) <= activities


@pytest.mark.parametrize(
    ("name", "record"),
    [
        pytest.param(name, record, id=name)
        for name, record in _LOCAL_RECORDS
        if record["change"]["activity"] not in _NOT_WRITTEN_BY_THE_CLI
    ],
)
def test_a_local_record_s_run_id_is_derived_from_its_own_inputs(name: str, record: dict[str, Any]) -> None:
    assert record["run"]["id"] == _RUN_IDS[record["change"]["activity"]](name, record)
