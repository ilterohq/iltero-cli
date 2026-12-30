"""How a report names an account and the kind of account it is."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from iltero_schemas.models.common.accounts import ILTERO_USER_ID_PROVIDER, Account, AccountKind
from iltero_schemas.models.common.commit_writers import NotNamedOutcome, Writer

# The kind of an account, in words.
KIND_WORDS: Final[dict[AccountKind, str]] = {"user": "user", "machine_user": "machine user", "app": "app"}
# What a writer the git host did not link to a known account is, in words.
NOT_LINKED_WORDS: Final[dict[NotNamedOutcome, str]] = {
    "no_account": "a commit author with no account",
    "deleted_account": "a deleted account",
    "account_of_another_kind": "an account that is neither a user nor an app, such as an organization",
}


# How a report names a user of the organization in Iltero, for each kind of account, by their user id.
USER_WORDS: Final[dict[AccountKind, str]] = {
    "user": "user {id}",
    "machine_user": "machine user {id}",
    "app": "a token or key of user {id}",
}


def account_words(account: Account) -> str:
    """The account named by its system and id, with its kind: ``github user account 4242``. A user of the
    organization in Iltero is named by their user id: ``user 6d0e9b52-…``."""
    if account.provider == ILTERO_USER_ID_PROVIDER:
        return USER_WORDS[account.account_kind].format(id=account.id)
    return f"{account.provider} {KIND_WORDS[account.account_kind]} account {account.id}"


def joined(parts: Sequence[str]) -> str:
    """The parts in one phrase: commas between them and "and" before the last."""
    if len(parts) < 2:
        return "".join(parts)
    return f"{', '.join(parts[:-1])} and {parts[-1]}"


def writers_words(writers: Sequence[Writer]) -> str:
    """Each account named once, whatever its role, then each kind of writer the git host did not link to an account."""
    named = {account_words(each.account) for each in writers if each.outcome == "named"}
    not_linked = {NOT_LINKED_WORDS[each.outcome] for each in writers if each.outcome != "named"}
    return joined(sorted(named) + sorted(not_linked))
