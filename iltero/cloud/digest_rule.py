"""The digest rule of a run the server opened, built from the key the server gives the run.

The server gives each run a key in every answer to a token request. The CLI reads the key here, once, and keeps it
inside the rule object. The key never leaves this process, and no message prints it.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from iltero_schemas.canonical import KEYED_PLAN_DIGEST_VERSIONS, keyed_plan_digest
from iltero_schemas.canonical.common.run_digest_key import RunDigestKey, keyed_given_file_digest
from iltero_schemas.canonical.iac.plan_addresses import keyed_addresses_named_in_plan
from iltero_schemas.canonical.iac.state import KEYED_STATE_DIGEST_VERSIONS
from iltero_schemas.models.iac.tool_names import IacTool

from iltero.core.logging import get_sensitive_filter

# Why a key the server sent was refused. It never holds the text, which may be a real key with one character wrong.
_NOT_A_KEY = "The run digest key is not in the form the contract requires."
# A fixed digest that belongs to no file. Two keys are the same when they give the same result for it, so the keys
# themselves are never compared.
_DIGEST_TO_COMPARE_KEYS_WITH = "sha256:" + "0" * 64


def run_digest_key(text: object) -> RunDigestKey:
    """The run's key, read from ``text`` as the server sent it. Raise ``ValueError`` with a fixed message, which never
    holds the text, when it is not a key.

    The text is registered with the log filter before anything can print it.
    """
    if not isinstance(text, str):
        raise ValueError(_NOT_A_KEY)
    get_sensitive_filter().add_value(text)
    try:
        return RunDigestKey.from_text(text)
    except ValueError:
        raise ValueError(_NOT_A_KEY) from None


def keyed_digests(text: object) -> KeyedDigests:
    """The digest rule of the run whose key the server sent as ``text``. The answer to a token request reads its key
    through this function, so the model never keeps the text."""
    return KeyedDigests(run_digest_key(text))


class KeyedDigests:
    """The rule of a run the server opened: each plan's digest, keyed with the run's key."""

    __slots__ = ("_key",)

    def __init__(self, key: RunDigestKey) -> None:
        self._key = key

    def __repr__(self) -> str:
        return "<KeyedDigests>"

    def has_same_key_as(self, other: KeyedDigests) -> bool:
        """Whether ``other`` is keyed with the same key."""
        return self.given_file(_DIGEST_TO_COMPARE_KEYS_WITH) == other.given_file(_DIGEST_TO_COMPARE_KEYS_WITH)

    def plan(self, tool: IacTool, document: Any, kept_copy: Callable[[], Any]) -> tuple[str, str]:
        return keyed_plan_digest(tool, document, self._key), KEYED_PLAN_DIGEST_VERSIONS[tool]

    def given_file(self, plain: str) -> str | None:
        return keyed_given_file_digest(plain, self._key)

    def state(self, tool: IacTool, plain: str, redacted: Callable[[], str]) -> tuple[str, str]:
        # In a run the server opened, the digest is keyed over the state's bytes as they were given. The state is not
        # redacted first.
        return keyed_given_file_digest(plain, self._key), KEYED_STATE_DIGEST_VERSIONS[tool]

    def plan_addresses(self, tool: IacTool, document: Any) -> list[str]:
        return keyed_addresses_named_in_plan(tool, document, self._key)
