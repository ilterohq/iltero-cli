"""The environment facts of a report: whether the environment is production, the pipeline definitions it allows,
and the pipeline definitions of the pre-deploy job and of the run.

A report reads possibly damaged records. A kept file that is missing is shown as not kept, and one the contract's
reader rejects is shown as not readable.
"""

from __future__ import annotations

from typing import Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import OPENED_BY_THE_SERVER
from iltero_schemas.models.common.kept_input_reader import read_kept_input
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinition, PipelineDefinition
from iltero_schemas.models.common.server_held_parts import VerifiedSource
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer

from iltero.assurance.car.kept_files import decided_by_scanner, kept_input
from iltero.assurance.car.loaded_record import Record

UNKNOWN_NO_SERVER_OPENED_THE_RUN: Final = "unknown: no server opened the run"
UNKNOWN_THE_SERVER_DID_NOT_SUPPLY_IT: Final = "unknown: the server did not supply it"
NO_DEFINITION_LISTED: Final = "none listed"
NOT_KEPT: Final = "not kept"
NOT_READABLE: Final = "not readable from the kept files"
SAME_AS_THE_JOB: Final = "the same as the pre-deploy job's"
JOB_LABEL: Final = "Pre-deploy job's pipeline definition (as the server verified it)"
STARTED_LABEL: Final = "Pipeline definition the run started from (as the server verified it)"
_SEPARATOR: Final = ", "


def _unknown(record: Record) -> str:
    """What to show for a part the server was to supply and that is not there."""
    if record.car.run.opened_by == OPENED_BY_THE_SERVER:
        return UNKNOWN_THE_SERVER_DID_NOT_SUPPLY_IT
    return UNKNOWN_NO_SERVER_OPENED_THE_RUN


def _allowed_definition(entry: AllowedPipelineDefinition) -> str:
    named = f"{entry.repository} {entry.path}"
    if entry.commit is not None:
        return f"{named} at commit {entry.commit}"
    return f"{named} at {entry.ref}"


def _definition(definition: PipelineDefinition) -> str:
    named = f"{definition.repository} {definition.path}"
    if definition.ref is not None:
        named += f" at {definition.ref}"
    return f"{named} (commit {definition.commit})"


def _verified_source(record: Record) -> VerifiedSource | NotSuppliedByTheServer | str:
    """The verified source a pre-deploy evaluation input holds, or the words that say why none can be shown.

    The contract has every input of a stage hold the same values, so the first one its checked reader accepts is
    enough. The result is ``NOT_KEPT`` when no such input is named or none is among the kept files, and
    ``NOT_READABLE`` when inputs are kept but the reader accepts none of them.
    """
    paths = {ref.digest: ref.path for ref in record.car.evidence_refs}
    kept = False
    for event in record.car.events_if_listed:
        digest = event.provenance.input_digest
        if event.evaluation.stage != Stage.PRE_DEPLOY or digest is None or decided_by_scanner(event):
            continue
        if digest not in paths or (data := kept_input(record, paths[digest])) is None:
            continue
        kept = True
        context = read_kept_input(data, digest)
        if not isinstance(context, str) and context.verified_source is not None:
            return context.verified_source
    return NOT_READABLE if kept else NOT_KEPT


def _job_rows(record: Record) -> tuple[tuple[str, str], ...]:
    if Stage.PRE_DEPLOY not in record.car.stages:
        return ()
    source = _verified_source(record)
    if isinstance(source, str):
        return ((JOB_LABEL, source),)
    if isinstance(source, NotSuppliedByTheServer):
        return ((JOB_LABEL, _unknown(record)),)
    started = SAME_AS_THE_JOB if source.pipeline_definition == source.job_definition else None
    return (
        (JOB_LABEL, _definition(source.job_definition)),
        (STARTED_LABEL, started or _definition(source.pipeline_definition)),
    )


def environment_rows(record: Record) -> tuple[tuple[str, str], ...]:
    """The rows that follow the environment's name: production, the allowed definitions, and the pre-deploy job's
    definition. A record with no environment has no production or allowed-definitions row."""
    rows: tuple[tuple[str, str], ...] = ()
    environment = record.car.subject.environment
    if environment is not None:
        production, allowed = environment.production, environment.allowed_pipeline_definitions
        if isinstance(production, NotSuppliedByTheServer):
            shown_production = _unknown(record)
        else:
            shown_production = "yes" if production else "no"
        if isinstance(allowed, NotSuppliedByTheServer):
            shown_allowed = _unknown(record)
        else:
            shown_allowed = _SEPARATOR.join(_allowed_definition(entry) for entry in allowed) or NO_DEFINITION_LISTED
        rows = (("Production", shown_production), ("Allowed pipeline definitions", shown_allowed))
    return rows + _job_rows(record)
