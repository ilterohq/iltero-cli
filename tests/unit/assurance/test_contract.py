"""Identifying the installed contract package through the package's own check."""

from __future__ import annotations

import pytest
from iltero_schemas.distribution import ContractIdentity, ContractIntegrityError

from iltero.assurance import contract as mod
from iltero.core.exceptions import EvaluatorError, IntegrityError

WHEEL = ContractIdentity("0.1.0", "wheel", "sha256:" + "ab" * 32)


@pytest.mark.parametrize(
    "identity",
    [WHEEL, ContractIdentity("0.1.0", "editable", None)],
    ids=["a published wheel", "an editable checkout"],
)
def test_the_package_identity_is_passed_through(monkeypatch: pytest.MonkeyPatch, identity: ContractIdentity) -> None:
    monkeypatch.setattr(mod, "installed_identity", lambda: identity)
    assert mod.contract_identity() == identity


def test_a_package_with_no_installed_metadata_is_an_evaluator_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "installed_identity", lambda: None)
    with pytest.raises(EvaluatorError, match="has no package metadata"):
        mod.contract_identity()


def test_a_changed_package_file_is_an_integrity_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def changed() -> ContractIdentity:
        raise ContractIntegrityError("iltero_schemas/opa/PIN.json is not what RECORD says")

    monkeypatch.setattr(mod, "installed_identity", changed)
    with pytest.raises(IntegrityError, match="PIN.json"):
        mod.contract_identity()
