"""The real plan fixture yields exactly the golden observation and redaction report."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.golden.iac.refresh import GOLDEN, golden_outputs

OUTPUTS = {path: data for path, data in golden_outputs().items() if path.is_relative_to(GOLDEN / "terraform")}


@pytest.mark.parametrize("path", list(OUTPUTS), ids=lambda path: path.name)
def test_the_golden_file_is_reproduced_byte_for_byte(path: Path) -> None:
    assert path.read_bytes() == OUTPUTS[path], f"{path.name} is out of date; run tests/golden/iac/refresh.py"


def test_the_golden_observation_carries_markers_not_values() -> None:
    observation = json.loads((GOLDEN / "terraform" / "plan-create.observation.json").read_text(encoding="utf-8"))
    database = observation["resources"][0]["after"]
    assert database["password"] == {
        "__redacted": True,
        "reason": "declared_sensitive",
        "present": True,
        "type": "string",
    }
    assert database["kms_key_id"] == {"__unknown": True, "reason": "known_after_deploy", "present": True}
    assert database["storage_encrypted"] is True
    topic = observation["resources"][14]["after"]
    assert topic["tags"]["login"]["reason"] == "declared_sensitive"
    assert topic["tags_all"]["login"]["reason"] == "sensitive_value_reuse"
    assert topic["tags"]["region"] == "eu-west-1"


def test_the_golden_move_observation_hides_a_copied_secret_in_the_prior_values() -> None:
    observation = json.loads((GOLDEN / "terraform" / "plan-move.observation.json").read_text(encoding="utf-8"))
    settings = observation["resources"][4]
    assert settings["before"]["input"]["token"]["reason"] == "declared_sensitive"
    # ``output`` mirrors ``input`` but the prior state carries no mark for it.
    assert settings["before"]["output"]["token"]["reason"] == "sensitive_value_reuse"
    assert settings["after"]["output"] == {"__unknown": True, "reason": "known_after_deploy", "present": True}


def test_the_golden_artifact_hides_provider_credentials_and_unplanned_values() -> None:
    artifact = json.loads((GOLDEN / "terraform" / "plan-shapes.artifact.json").read_text(encoding="utf-8"))
    providers = artifact["configuration"]["provider_config"]
    assert providers["aws.west"]["expressions"]["secret_key"]["reason"] == "provider_configuration"
    switched_off = artifact["configuration"]["root_module"]["resources"][9]["expressions"]
    assert switched_off["value"]["constant_value"]["reason"] == "unplanned_configuration"
