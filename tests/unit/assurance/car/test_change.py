"""Reading a record's change as the kind a command expects."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.change_types import ACTIVITIES, ImageBuild
from iltero_schemas.models.common.car import CAR
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.change import CONTENT_OF, checked_content_of, iac_change
from iltero.core.exceptions import InvalidInputError
from tests.unit.assurance.car.collected_events import collected_events
from tests.unit.assurance.car.runtime_vector_helpers import record_of


def test_a_record_of_an_image_build_is_refused_where_an_iac_change_is_read() -> None:
    car = CAR.model_construct(change=ImageBuild.model_construct(activity="image_build"))
    with pytest.raises(InvalidInputError, match="is about an image build, not an infrastructure"):
        iac_change(car)


def _record(name: str) -> dict[str, Any]:
    """One of the contract's sample records."""
    document: dict[str, Any] = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    return document


def _change(name: str) -> dict[str, Any]:
    """The ``change`` of one of the contract's sample records."""
    change: dict[str, Any] = _record(name)["change"]
    return change


def test_an_iac_change_s_record_checked_its_plan() -> None:
    plan = _change("iac/local_run.json")["plan"]
    content = checked_content_of(_record("iac/local_run.json"))
    assert content.digest == plan["digest"]
    assert content.unit_entry == {"plan": {"digest": plan["digest"], "artifact_digest": plan["artifact_digest"]}}


def test_an_image_build_s_record_checked_its_image() -> None:
    image = _change("image/local_run_build.json")["image"]
    content = checked_content_of(_record("image/local_run_build.json"))
    assert content.digest == image["digest"]
    assert content.unit_entry == {"image": {"repository": image["repository"], "digest": image["digest"]}}


def test_an_image_deployment_s_record_checked_its_image() -> None:
    image = _change("image/local_run_deploy_rolled_out.json")["image"]
    content = checked_content_of(_record("image/local_run_deploy_rolled_out.json"))
    assert content.digest == image["digest"]
    assert content.unit_entry == {"image": {"repository": image["repository"], "digest": image["digest"]}}


def test_a_runtime_check_s_record_checked_what_its_evaluations_name(tmp_path: Path) -> None:
    record = record_of("iac/tracked_run_runtime_check", tmp_path)
    content = checked_content_of(record.document)
    # The record lists no event, so what its evaluations name is read from the files that hold them.
    events = collected_events(record)
    named = {
        (each.provenance.checked_content.reading_digest, tuple(each.provenance.checked_content.identities_digests))
        for each in events
        if each.provenance.checked_content is not None
    }
    assert len(events) > 1 and len(named) == 1
    ((reading, served),) = named
    assert served != ()
    assert content.digest == reading
    assert content.unit_entry == {"reading": {"digest": reading, "identities_digests": list(served)}}


def test_every_activity_the_contract_names_has_its_checked_content() -> None:
    assert set(CONTENT_OF) == set(ACTIVITIES)
