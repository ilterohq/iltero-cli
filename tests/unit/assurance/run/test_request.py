"""The options every stage shares: the project's redaction policy, held to the run that a server or the CLI opened."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from iltero_schemas.opa import EVALUATOR_MEMORY_BYTES, EVALUATOR_TIMEOUT_SECONDS

from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run import request as request_module
from iltero.assurance.run.origin import RunOrigin, local_origin
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.server_reply import NO_REPLY
from iltero.config.schema import ExemptPath, RedactionConfig
from iltero.core.exceptions import UsageError
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.run.test_origin import _rules, _terms

_EXEMPTING = policy_from_config(
    RedactionConfig(additional_paths=[], exempt_paths=[ExemptPath(path="tags.owner", reason="public")])
)


def _request(origin: RunOrigin) -> AssureRequest:
    return AssureRequest(
        out_dir=Path("out"),
        unit="root",
        environment=None,
        config=None,
        assertions=[],
        custom_policies=[],
        scans=(),
        advisory=False,
        scratch=Path("scratch"),
        scratch_dir=Path("state"),
        opa_path=None,
        sandbox=Sandbox(timeout_seconds=EVALUATOR_TIMEOUT_SECONDS, memory_bytes=EVALUATOR_MEMORY_BYTES),
        origin=origin,
        signing_keys_source=signing_keys_source(),
    )


def test_every_stage_of_a_run_the_server_opened_refuses_a_path_let_through_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every stage, whatever its change type, reads its policy here, so one refusal covers them all."""
    monkeypatch.setattr(request_module, "project_policy", lambda config: _EXEMPTING)
    with pytest.raises(UsageError, match="redaction.exempt_paths"):
        _ = _request(RunOrigin(_terms(), _rules(), NO_REPLY)).policy


def test_a_run_of_the_cli_s_own_keeps_the_paths_its_project_lets_through(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(request_module, "project_policy", lambda config: _EXEMPTING)
    assert _request(dataclasses.replace(local_origin(advisory=False))).policy == _EXEMPTING
