"""What the report of any scanner of the deployed resources covers and names."""

from __future__ import annotations

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.iac.run.scanners import tools_at
from iltero.assurance.iac.runtime.deployed_reading import deployed_reading_reader, resource_names


def test_every_scanner_of_the_deployed_resources_has_a_reader() -> None:
    assert tools_at(Stage.RUNTIME)
    assert all(deployed_reading_reader(tool) is not None for tool in tools_at(Stage.RUNTIME))


def test_a_scanner_of_the_plan_has_none() -> None:
    assert deployed_reading_reader("checkov") is None


def test_the_empty_reading_names_no_resource() -> None:
    assert resource_names(None) == ()
