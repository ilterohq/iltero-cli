"""Shared by the tests that need the real pinned evaluator: the binary, and a skip when there is none."""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.compiler import RegoModule, package_of

from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.opa_binary import OpaBinary, resolve_opa, vendored_path

OVERRIDE = os.environ.get("ILTERO_OPA_PATH")
requires_opa = pytest.mark.skipif(
    not vendored_path().exists() and not OVERRIDE, reason="no pinned opa binary available on this machine"
)


@pytest.fixture(scope="module")
def binary() -> OpaBinary:
    resolved = resolve_opa(Path(OVERRIDE) if OVERRIDE else None)
    assert resolved is not None
    return resolved


# The shipped plan-stage assertions only scanners decide. They run no evaluator, because no scanner report is given.
SCANNER_ONLY = {"ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY"}


def hand_written_module(assertion_id: str, body: str) -> RegoModule:
    """A module written by hand, for what a compiled one never does."""
    source = f"package {package_of(assertion_id)}\n\n{body}\n".encode()
    return RegoModule(assertion_id, package_of(assertion_id), "", source, digest(source))


def with_only(compiled: CompiledSet, module: RegoModule) -> CompiledSet:
    """The set reduced to the rule that ``module`` names. That rule runs ``module`` instead of its compiled one."""
    rules = [rule for rule in compiled.assertions if rule.id == module.assertion_id]
    assert len(rules) == 1, f"the set holds {len(rules)} rules named {module.assertion_id}"
    (rule,) = rules
    return replace(compiled, assertions=(replace(rule, module=module),))
