"""Reading the values a state after the apply holds for a few named resources."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.iac.adapters.terraform.values_after_apply import load_values_after_apply
from iltero.assurance.iac.context.settling import redacted_values
from iltero.assurance.redaction.policy import policy_from_config
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM_FIXTURES

STATE = TERRAFORM_FIXTURES / "apply" / "create.state.json"


def test_only_the_named_resources_are_read() -> None:
    reading = load_values_after_apply(STATE, ["random_password.db"])
    assert list(reading.resources) == ["random_password.db"]
    assert reading.state.source_digest.startswith("sha256:")


def test_the_values_terraform_marks_sensitive_are_marked_under_the_resource_s_address() -> None:
    reading = load_values_after_apply(STATE, ["random_password.db"])
    assert {mark.path for mark in reading.marks} == {
        ("random_password.db", "bcrypt_hash"),
        ("random_password.db", "result"),
    }


def test_an_address_the_state_does_not_hold_is_left_out() -> None:
    assert load_values_after_apply(STATE, ["random_password.gone"]).resources == {}


def test_a_plan_given_as_the_state_is_refused() -> None:
    with pytest.raises(InvalidInputError, match="This file is a plan, not a state"):
        load_values_after_apply(TERRAFORM_FIXTURES / "apply" / "create.plan.json", ["random_password.db"])


def _state_with(tmp_path: Path, edit: Callable[[dict[str, Any]], None]) -> Path:
    document = json.loads(STATE.read_bytes())
    edit(document)
    path = tmp_path / "state.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _resource(document: dict[str, Any], address: str) -> dict[str, Any]:
    resource: dict[str, Any] = next(
        r for r in document["values"]["root_module"]["resources"] if r["address"] == address
    )
    return resource


def test_a_copy_of_a_value_another_resource_marks_sensitive_is_hidden(tmp_path: Path) -> None:
    secret = _resource(json.loads(STATE.read_bytes()), "random_password.db")["values"]["result"]

    def plant(document: dict[str, Any]) -> None:
        _resource(document, "local_file.manifest")["values"]["content"] = f"password={secret}"

    reading = load_values_after_apply(_state_with(tmp_path, plant), ["local_file.manifest"])
    assert secret in reading.state.sensitive_values
    values, report = redacted_values(reading, policy_from_config(None))
    assert secret not in json.dumps(values)
    assert any(item["path"][-1] == "content" for item in report["redacted"])


DATA_SOURCE = {"address": "data.vault_generic_secret.db", "mode": "data", "type": "vault_generic_secret", "name": "db"}


@pytest.mark.parametrize("holder", ["data source", "deposed object", "data source in a module", "output"])
def test_a_copy_of_a_value_marked_sensitive_outside_the_current_resources_is_hidden(
    tmp_path: Path, holder: str
) -> None:
    secret = "made-up-value-of-another-object"

    def plant(document: dict[str, Any]) -> None:
        root = document["values"]["root_module"]
        held = {"values": {"data": {"key": secret}}, "sensitive_values": {"data": {"key": True}}}
        if holder == "deposed object":
            root["resources"].append({**_resource(document, "random_password.db"), "deposed_key": "0a1b2c3d", **held})
        elif holder == "data source":
            root["resources"].append({**DATA_SOURCE, **held})
        elif holder == "output":
            document["values"]["outputs"]["made_up"] = {"sensitive": True, "type": "string", "value": secret}
        else:
            nested = {**DATA_SOURCE, "address": f"module.db.{DATA_SOURCE['address']}", **held}
            root.setdefault("child_modules", []).append({"address": "module.db", "resources": [nested]})
        # Plain words around the copy, so no rule about how a value looks hides it.
        _resource(document, "local_file.manifest")["values"]["content"] = f"copied here {secret} by a provider"

    wanted = ["local_file.manifest", "random_password.db", DATA_SOURCE["address"]]
    reading = load_values_after_apply(_state_with(tmp_path, plant), wanted)
    # The other object's values are read only to hide their copies. They never stand for a resource.
    assert list(reading.resources) == ["local_file.manifest", "random_password.db"]
    assert "result" in reading.resources["random_password.db"]
    values, _ = redacted_values(reading, policy_from_config(None))
    assert secret not in json.dumps(values)


def test_a_value_shaped_like_a_marker_the_cli_writes_is_refused(tmp_path: Path) -> None:
    def forge(document: dict[str, Any]) -> None:
        _resource(document, "local_file.manifest")["values"]["content"] = {"__redacted": True}

    with pytest.raises(InvalidInputError):
        load_values_after_apply(_state_with(tmp_path, forge), ["local_file.manifest"])


def test_a_resource_the_apply_did_not_finish_is_refused(tmp_path: Path) -> None:
    def taint(document: dict[str, Any]) -> None:
        _resource(document, "local_file.manifest")["tainted"] = True

    with pytest.raises(InvalidInputError, match="marked these as tainted: local_file.manifest"):
        load_values_after_apply(_state_with(tmp_path, taint), ["local_file.manifest"])


def test_only_the_first_three_tainted_resources_are_named_and_the_message_says_so(tmp_path: Path) -> None:
    named: list[str] = []

    def taint(document: dict[str, Any]) -> None:
        for resource in document["values"]["root_module"]["resources"]:
            if resource["mode"] == "managed":
                resource["tainted"] = True
                named.append(resource["address"])

    state = _state_with(tmp_path, taint)
    with pytest.raises(InvalidInputError) as refused:
        load_values_after_apply(state, named)
    assert len(named) > 3
    listed = ", ".join(sorted(named)[:3])
    assert f"marked {len(named)} resources as tainted. The first three are {listed}." in str(refused.value)


def test_a_resource_without_values_is_refused(tmp_path: Path) -> None:
    def strip(document: dict[str, Any]) -> None:
        del _resource(document, "local_file.manifest")["values"]

    with pytest.raises(InvalidInputError, match="The resource has no values"):
        load_values_after_apply(_state_with(tmp_path, strip), ["local_file.manifest"])


def test_with_no_address_the_whole_state_is_still_read(tmp_path: Path) -> None:
    """A local run names the state by a digest of its content, so a file that is not a state is refused
    even when no value of it is read."""
    not_json = tmp_path / "state.json"
    not_json.write_bytes(b"not a state")
    with pytest.raises(InvalidInputError, match="not valid JSON"):
        load_values_after_apply(not_json, [])
