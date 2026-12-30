"""A local check in a project linked to a server: on a developer's machine, or in a CI job a pull request started.

In a project linked to a server, a check normally runs in CI, in a tracked run,
which the server opens. ``--local`` runs it as a local run instead, so a
developer can check before pushing, and a pull request can preview the check.
Its record is a local record, so it is never uploaded.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from iltero_schemas.models.common.assertion import Stage

from iltero.core.ci import detect_provider, is_ci
from iltero.core.exceptions import UsageError

# What a ``--local`` check tells the person who runs it.
LOCAL_CHECK: Final = (
    "This is a local check. Its record is a local record. No server holds it, and it cannot be uploaded."
)
# What a ``--local`` check in a CI job a pull request started tells the pull request's reader.
PULL_REQUEST_PREVIEW: Final = (
    "This is a preview of the pull request. It is a local check. Its record is a local record. No server holds it, "
    "and it cannot be uploaded. It checks the project's own assertions. The check after the merge uses the "
    "assertions the server sets, so its result may differ."
)


def check_local(environ: Mapping[str, str], stage: Stage, *, upload: bool, store: bool) -> str:
    """Refuse ``--local`` where its record could pass for a tracked record. Return what the check tells its reader.

    It runs on a developer's machine, or in a CI job a pull request started, to preview the check before the merge.
    Any other CI job runs in a run the server opens. It checks a plan only, and is never uploaded or stored.
    """
    notice = LOCAL_CHECK
    if is_ci(environ):
        provider = detect_provider(environ)
        if provider is None:
            raise UsageError(
                "--local runs in CI only in a job that a pull request started. The CLI cannot name this CI system, "
                "so it cannot tell what started the job. Remove --local."
            )
        if not provider.started_by_pull_request(environ):
            raise UsageError(
                "--local runs in CI only in a job that a pull request started. A pull request did not start this "
                "job, so its check runs in a run the server opens. Remove --local."
            )
        notice = PULL_REQUEST_PREVIEW
    if upload:
        raise UsageError("--upload sends a record to the server that opened its run. A --local check has no such run.")
    if store:
        raise UsageError(
            "--store keeps a record in the storage the server names for its run. A --local check has no such run."
        )
    if stage is Stage.PRE_DEPLOY:
        raise UsageError("The pre-deploy stage reads the server's reply, so it cannot run with --local.")
    if stage is not Stage.PLAN:
        raise UsageError(
            "A deployment in a linked project is checked in CI, in a run the server opens. --local checks a plan only."
        )
    return notice
