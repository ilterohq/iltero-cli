"""How a report names an account."""

from __future__ import annotations

import pytest
from iltero_schemas.models.common.accounts import Account

from iltero.assurance.car.accounts import account_words

ILTERO_USER_ID = "6d0e9b52-7a41-4c3f-9e85-2b1f0c7a4d93"


def test_an_account_at_a_git_host_is_named_by_its_system_kind_and_id() -> None:
    account = Account.model_validate({"provider": "github", "id": "4242", "account_kind": "user"})
    assert account_words(account) == "github user account 4242"


@pytest.mark.parametrize(
    ("kind", "words"),
    [
        ("user", f"user {ILTERO_USER_ID}"),
        ("machine_user", f"machine user {ILTERO_USER_ID}"),
        ("app", f"a token or key of user {ILTERO_USER_ID}"),
    ],
)
def test_a_user_of_the_organization_is_named_by_user_id_never_by_the_code_name(kind: str, words: str) -> None:
    account = Account.model_validate({"provider": "iltero_user_id", "id": ILTERO_USER_ID, "account_kind": kind})
    assert account_words(account) == words
