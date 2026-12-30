"""The vulnerability scans a build run owes, from the server's answer to the token request.

The server's build policy names the groups of scanners a build needs. When it names any, the CLI runs those scanners
itself, with the databases the server chose. A run the CLI cannot scan for stops here (exit 4), before anything is
downloaded for the scans.
"""

from __future__ import annotations

from datetime import datetime
from typing import Final

from iltero_schemas.scanners import SCANNER_PIN_DIGEST

from iltero.assurance.run.served_scans import ServedImageScans
from iltero.assurance.scanners.pinned.deadline import ScanDeadline
from iltero.cloud.models.runs import RunTokenResponse
from iltero.core.exceptions import EvaluatorError, IntegrityError

# How long before the run token expires the scans must have ended. The stage then evaluates the image, writes its
# record and sends it, and an upload the server asks to repeat needs the token to be valid still.
SECONDS_TO_SEND_THE_RECORD: Final = 10 * 60


def served_image_scans(answer: RunTokenResponse) -> ServedImageScans | None:
    """What the server fixed for the scans of the build run, or ``None`` when the run requires no scanner. Call it as
    soon as the answer arrives, because the time the token has left is counted from the call."""
    settings = answer.run_settings
    tools = {tool for group in settings.scanner_requirements for tool in group.any_of}
    if not tools:
        return None
    for missing in settings.vulnerability_databases_not_served:
        if missing.tool in tools:
            raise EvaluatorError(
                f"{missing.described}. The CLI runs every scanner the run names, so the image cannot be checked."
            )
    limit = settings.vulnerability_database_age_limit
    if limit is None:
        raise IntegrityError("The server requires image scanners, but names no vulnerability database for them.")
    if settings.scanner_pin_digest != SCANNER_PIN_DIGEST:
        raise EvaluatorError(
            "The run was opened for other scanner releases than the ones this CLI runs. Use the CLI version your "
            "organization's other jobs use, or update it, and start a new run."
        )
    lifetime = datetime.fromisoformat(answer.expires_at) - datetime.fromisoformat(answer.server_time)
    deadline = ScanDeadline.after(lifetime.total_seconds() - SECONDS_TO_SEND_THE_RECORD)
    return ServedImageScans(tuple(settings.vulnerability_databases), limit.days, deadline)
