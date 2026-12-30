"""Redaction as the CLI applies it: a tree the contract cannot report on is refused as input, naming what it was."""

from __future__ import annotations

import pytest

from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.redaction.refusing import redact_or_refuse
from iltero.core.exceptions import InvalidInputError

# Built from parts, so no file holds a whole credential shape.
_KEY_SHAPED_LIKE_A_CREDENTIAL = "AKIA" + "Z" * 16


def test_an_object_key_shaped_like_a_credential_is_refused_as_input_naming_the_tree() -> None:
    tree = {"tags": {_KEY_SHAPED_LIKE_A_CREDENTIAL: "x"}}
    with pytest.raises(InvalidInputError, match=r"^the plan: .*shaped like a credential") as refused:
        redact_or_refuse(
            tree,
            (),
            policy_from_config(None),
            subject="artifact",
            what="the plan",
            anchors=((),),
            known_sensitive=(),
            names=(),
        )
    # The message names where the key is, never the key itself.
    assert _KEY_SHAPED_LIKE_A_CREDENTIAL not in str(refused.value)


def test_a_tree_the_contract_can_report_on_comes_back_redacted() -> None:
    tree = {"password": "hunter2", "name": "web"}
    done = redact_or_refuse(
        tree,
        (),
        policy_from_config(None),
        subject="artifact",
        what="the plan",
        anchors=((),),
        known_sensitive=(),
        names=(),
    )
    assert done.tree["name"] == "web" and done.tree["password"]["__redacted"] is True
    assert done.report.redacted == [{"path": ["password"], "reason": "deny_key", "value_change": None}]
