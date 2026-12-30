"""The contract's scanner report vectors, read through the CLI's own adapters: each gives the observations it expects.

The vectors are Checkov and Trivy reports captured from real runs, and one Trivy report written by hand, in the form a
stage keeps. Among them is a Checkov report of a plan that changes nothing, which holds only Checkov's summary.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.iac.run.scanners import reader_of
from iltero.core.exceptions import InvalidInputError

_VECTORS = Path(str(VECTORS))
_REPORTS = _VECTORS / "scanner_reports" / "iac"
_OBSERVATIONS = _VECTORS / "scanner_observations" / "iac"
# The key a redaction marker uses in a kept report to say a value was hidden.
_HIDDEN_VALUE_KEY = '"__redacted"'
_CASES: list[dict[str, Any]] = json.loads((_REPORTS / "cases.json").read_text(encoding="utf-8"))


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case["name"])
def test_each_report_gives_the_observations_the_contract_expects(case: dict[str, Any]) -> None:
    expected = _json(_OBSERVATIONS / case["observations"])
    source = Source(
        report_digest=expected["report_digest"],
        kept_plan_digest=expected["kept_plan_digest"],
        rules_digest=expected["rules_digest"],
        configuration_digest=expected["configuration_digest"],
        ran_by=expected["ran_by"],
        input_kind=expected["input_kinds"][0] if expected["ran_by"] == "iltero_cli" else None,
    )
    adapter = reader_of(case["tool"], named_by="--scanner")
    observed = adapter.read(_json(_REPORTS / case["report"]), _json(_REPORTS / case["plan_addresses"]), source)
    assert observed.model_dump(mode="json", by_alias=True) == expected
    assert expected["kept_plan_digest"] == case["kept_plan_digest"]


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case["name"])
def test_a_report_in_the_kept_form_is_kept_as_it_is(case: dict[str, Any], tmp_path: Path) -> None:
    """Loading a report the stage already keeps changes nothing: a Checkov summary-only report is kept as given.

    A report that holds a redaction marker is the form the stage keeps after it hid a value. The CLI never reads one as
    a tool's output, so it refuses to load it.
    """
    report = _REPORTS / case["report"]
    if _HIDDEN_VALUE_KEY in report.read_text(encoding="utf-8"):
        with pytest.raises(InvalidInputError, match="uses a key reserved for redaction markers"):
            reader_of(case["tool"], named_by="--scanner").load(report, [])
        return
    loaded = reader_of(case["tool"], named_by="--scanner").load(report, [])
    assert loaded.document == _json(report)


def test_the_vectors_include_a_checkov_report_of_a_plan_that_changes_nothing() -> None:
    assert "no_change_checkov" in {case["name"] for case in _CASES}
