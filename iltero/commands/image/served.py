"""What every stage of ``image check`` does around a run the server opened: say which run it is in, and keep and
send what it wrote."""

from __future__ import annotations

import os
from pathlib import Path

from iltero_schemas.models.common.assertion import Stage

from iltero.cloud.artifacts.store import UPLOAD_SKIPPED, storage_for, store_stage, upload_may_follow
from iltero.cloud.session import Session
from iltero.cloud.submit import upload as submit
from iltero.commands._check_output import CheckOutput
from iltero.core.console import print_warning
from iltero.core.exit_codes import ExitCode, highest


def announce(session: Session, output: CheckOutput, *, store: bool) -> None:
    """Say which run the stage opened or joined, and what the job's reader must know. With ``--store``, stop before
    the stage runs when the CLI cannot use the run's storage."""
    if session.server is not None:
        joined = "opened" if session.server.opened else "joined"
        output.info(f"This stage {joined} run {session.server.run_id} on the server.")
    if session.warning is not None:
        print_warning(session.warning)
    if store:
        storage_for(session.require_server().artifact_store)


def keep_and_send(
    session: Session,
    output: CheckOutput,
    code: ExitCode,
    *,
    out_dir: Path,
    unit: str,
    stage: Stage,
    store: bool,
    upload: bool,
) -> ExitCode:
    """Keep the stage's files in the run's storage with ``--store``, and send them to the server with
    ``--upload``. Print the JSON object when one was asked for. Return the stage's exit code ``code``, or the store's
    or the upload's when it ranks higher."""
    stored = ExitCode.OK
    if store:
        server = session.require_server()
        report = store_stage(server.artifact_store, out_dir=out_dir, unit=unit, run_id=server.run_id)
        stored = output.step("store", report)
        code = highest([code, stored])
    if upload and not upload_may_follow(stored):
        output.skipped("upload", UPLOAD_SKIPPED)
    elif upload:
        sent = submit(session.require_server(), os.environ, out_dir=out_dir, unit=unit, stage=stage)
        code = highest([code, output.step("upload", sent)])
    return output.finish(code)
