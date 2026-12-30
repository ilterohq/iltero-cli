"""What a user is told when something fails at a stage that follows the change.

The apply has already run by then, whether it succeeded or not, so the stage says what to do next rather than only
what went wrong.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final

from iltero_schemas.models.common.assertion import Stage

from iltero.core.exceptions import IlteroError

# The stages that add to the record of a change already applied.
STAGES_AFTER_THE_CHANGE: Final = frozenset({Stage.POST_DEPLOY, Stage.POST_VERIFY})
# What ends a failure about the signing keys at those stages.
RUN_THE_STAGE_AGAIN: Final = (
    "The deployment has already run, and this stage is not recorded. Keep the files this stage read, and run this "
    "stage again with them once the problem is solved."
)
# The same, when the file lists only keys that can verify nothing. Whether running again helps depends on the operator.
ASK_BEFORE_RUNNING_AGAIN: Final = (
    "The deployment has already run, and this stage is not recorded. Keep the files this stage read, and ask the "
    "server's operator why the signing keys file lists no key that can verify."
)
# What ends the refusal of a record whose earlier bundle key has been revoked.
REVOKED_EARLIER_KEY: Final = (
    "The key is revoked, so the CLI can no longer confirm that the earlier record's checks came from the server. The "
    "deployment has already run, and this stage cannot be recorded. Keep the files this stage read, and ask the "
    "server's operator what to do."
)
# A failure that already ends with one of these says what to do, and gets no second ending.
_ENDINGS: Final = frozenset({RUN_THE_STAGE_AGAIN, ASK_BEFORE_RUNNING_AGAIN, REVOKED_EARLIER_KEY})


@contextmanager
def after_an_applied_change(stage: Stage, failures: type[IlteroError]) -> Iterator[None]:
    """At a stage that follows the change, end a failure of ``failures`` with what the user does next. A failure that
    already says so keeps its own words."""
    try:
        yield
    except failures as error:
        if stage in STAGES_AFTER_THE_CHANGE and _ENDINGS.isdisjoint(error.next_steps):
            error.next_steps = (*error.next_steps, RUN_THE_STAGE_AGAIN)
        raise
