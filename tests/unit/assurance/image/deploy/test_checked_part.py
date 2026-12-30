"""The image deploy's later stages run the redaction policy over their part of the input, and refuse a hidden value."""

from __future__ import annotations

import pytest

from iltero.assurance.image.deploy.context import DEPLOYMENT_SUBJECT, DRIFT_CHECK_SUBJECT, checked_part
from iltero.assurance.redaction.policy import policy_from_config
from iltero.core.exceptions import InvalidInputError

POLICY = policy_from_config(None)


@pytest.mark.parametrize(
    ("subject", "named"), [(DEPLOYMENT_SUBJECT, "deployment"), (DRIFT_CHECK_SUBJECT, "drift check")]
)
def test_a_part_that_names_a_hidden_value_is_refused_and_named(subject: str, named: str) -> None:
    with pytest.raises(
        InvalidInputError, match=f"The {named} names something that the redaction policy hides, at note"
    ):
        checked_part({"note": "ilt_" + "a" * 20}, POLICY, subject=subject)


@pytest.mark.parametrize("subject", [DEPLOYMENT_SUBJECT, DRIFT_CHECK_SUBJECT])
def test_a_part_that_hides_nothing_names_its_kind(subject: str) -> None:
    report = checked_part({"digest": "sha256:" + "1" * 64}, POLICY, subject=subject)
    assert (report.subject["kind"], report.redacted, report.unknown, report.exempted) == (subject, [], [], [])
