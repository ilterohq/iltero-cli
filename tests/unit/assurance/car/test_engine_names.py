"""How a report names each evaluator a record names."""

from __future__ import annotations

import pytest

from iltero.assurance.car.report.words import engine_name


@pytest.mark.parametrize(
    ("engine", "name"),
    [("opa", "OPA"), ("checkov", "Checkov"), ("trivy", "Trivy"), ("grype", "Grype"), ("prowler", "Prowler")],
)
def test_an_evaluator_is_named_as_expected(engine: str, name: str) -> None:
    assert engine_name(engine) == name
