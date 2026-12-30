"""The plan digests tests expect, by the rule of the run that names them.

A local run names a plan by the digest of its redacted copy, under the project's policy. A run the server
opened names it by a digest keyed with the run's key, which the test server gives as ``RUN_DIGEST_KEY_VALUE``.
"""

from __future__ import annotations

import base64
import urllib.parse
from typing import Any

from iltero_schemas.canonical.common.run_digest_key import RunDigestKey
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.iac.adapters.terraform.deployment import read_deployment
from iltero.assurance.iac.context.plan import plan_facts
from iltero.assurance.iac.readings import (
    ApplyReading,
    DeploymentReading,
    DigestedState,
    PlanDigest,
    PlanReading,
    StateReading,
)
from iltero.assurance.iac.state_digest import digested
from iltero.assurance.iac.tools import tool_named
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.cloud.digest_rule import KeyedDigests
from tests.unit.cloud.conftest import RUN_DIGEST_KEY_VALUE


def key_forms(key_text: str = RUN_DIGEST_KEY_VALUE) -> tuple[bytes, ...]:
    """The forms a run's key could leak in: as it is, percent-encoded, and base64-encoded."""
    return tuple(
        form.encode()
        for form in (key_text, urllib.parse.quote(key_text, safe=""), base64.b64encode(key_text.encode()).decode())
    )


def tool_run_plan_digest(reading: PlanReading, policy: RedactionPolicy | None = None) -> PlanDigest:
    """The digest a local run names ``reading``'s plan by, under ``policy`` (the default policy if none)."""
    used = policy_from_config(None) if policy is None else policy
    return plan_facts(reading, tool_named(reading.tool), used, digests=TOOL_RUN_DIGESTS, saved_plan=None).digest


def served_digests(key_text: str = RUN_DIGEST_KEY_VALUE) -> KeyedDigests:
    """The digest rule of a run the test server opened with the key ``key_text``."""
    return KeyedDigests(RunDigestKey.from_text(key_text))


def served_plan_digest(document: dict[str, Any]) -> PlanDigest:
    """The digest a run the test server opened names the Terraform plan ``document`` by."""
    value, version = served_digests().plan("terraform", document, lambda: None)
    return PlanDigest(value, version, "terraform")


def tool_run_state(state: StateReading) -> DigestedState:
    """``state`` named as a local run names it under the default policy: by its redacted digest."""
    return digested(TOOL_RUN_DIGESTS, state, policy_from_config(None), named="state")


def tool_run_deployment(plan: PlanReading, log: ApplyReading, state: StateReading | None) -> DeploymentReading:
    """What Terraform's adapter reads of the three files, with the state named as a local run names it."""
    return read_deployment(plan, log, None if state is None else tool_run_state(state))
