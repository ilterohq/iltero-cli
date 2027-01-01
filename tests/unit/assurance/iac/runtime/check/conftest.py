"""Fixtures of the tests of a runtime check in a run the server opened."""

from __future__ import annotations

import pytest

from iltero.assurance.iac.runtime.check import reading, refusals, tracked
from tests.smoke.tracked_vectors import trust_the_vector_keys
from tests.unit.assurance.iac.runtime.check.tracked_samples import MAIN, OBSERVED_AT, sample
from tests.written_vectors import named_contract


@pytest.fixture
def as_the_tracked_samples(monkeypatch: pytest.MonkeyPatch, written_as_the_samples: None) -> None:
    """Write as the contract's samples were written: the same time, CLI version and contract.

    The samples date their report almost seven minutes after the server issued the token, which the CLI refuses, so
    the allowance is widened here. ``test_tracked_rules`` tests the refusal at its real value.
    """
    named_contract(monkeypatch, sample(MAIN).record)
    trust_the_vector_keys(monkeypatch)
    monkeypatch.setattr(tracked, "now_rfc3339_milliseconds", lambda: OBSERVED_AT)
    monkeypatch.setattr(reading, "now_rfc3339_milliseconds", lambda: OBSERVED_AT)
    monkeypatch.setattr(refusals, "RUNNER_CLOCK_ALLOWANCE_SECONDS", 600)
