"""What a runtime check refuses about its reading before it writes any record.

No message names a cloud account. An account number is private, and the person who reads the message knows their
own environment.
"""

from __future__ import annotations

from collections.abc import Sequence

from iltero_schemas.models.common.cloud_accounts import AccountsRead, ExpectedAccounts, accounts_not_expected
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    RUNNER_CLOCK_ALLOWANCE_SECONDS,
    nanoseconds_between,
)
from iltero_schemas.statement.runtime_differences import RUNTIME_SCAN_ALLOWANCE_SECONDS

from iltero.assurance.run.explain import plural
from iltero.core.exceptions import InvalidInputError

_SECONDS_PER_HOUR = 60 * 60
_SECONDS_PER_MINUTE = 60


def refuse_accounts_not_expected(expected: Sequence[ExpectedAccounts], covers: Sequence[AccountsRead]) -> None:
    """Refuse a reading of a cloud account that the server does not expect for the environment.

    ``expected`` is what the run settings list. An empty list means that no account is expected.
    """
    unexpected = accounts_not_expected(expected, covers)
    if not unexpected:
        return
    if not expected:
        raise InvalidInputError(
            "The report covers a cloud account, but no cloud account is set for this environment on the server. "
            "Set the environment's expected cloud accounts there, then check again."
        )
    accounts = plural(len(unexpected), "cloud account", "cloud accounts")
    raise InvalidInputError(
        f"The report covers {accounts} that the server does not expect for this environment. Check that the scanner "
        "reads the right accounts, or add them to the environment's expected cloud accounts on the server."
    )


def refuse_a_reading_outside_its_time(read_at: str | None, token_issued_at: str) -> None:
    """Refuse a reading made too long before, or too long after, the server issued the stage's run token.

    ``read_at`` is when the scanner read the resources. It is ``None`` for the empty reading, which has no time.
    """
    if read_at is None:
        return
    age = nanoseconds_between(read_at, token_issued_at)
    if age > RUNTIME_SCAN_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND:
        hours = plural(RUNTIME_SCAN_ALLOWANCE_SECONDS // _SECONDS_PER_HOUR, "hour", "hours")
        raise InvalidInputError(
            f"The report was made more than {hours} before the server issued the run token. "
            "Run the scanner again, then run the check again."
        )
    if -age > RUNNER_CLOCK_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND:
        minutes = plural(RUNNER_CLOCK_ALLOWANCE_SECONDS // _SECONDS_PER_MINUTE, "minute", "minutes")
        raise InvalidInputError(
            f"The report is dated more than {minutes} after the server issued the run token. Check the clock of the "
            "machine that ran the scanner, then scan again and run the check again."
        )
