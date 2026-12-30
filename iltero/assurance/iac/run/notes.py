"""Short notes that post-deploy writes when it does not add to a record.

Post-deploy writes a note in two cases. The note is not a record, and it
does not change the record.

- Refused: a check stopped post-deploy before it evaluated anything. For
  example, the applied plan, the apply log and the state do not come from
  the same apply. The note names the check that failed.
- Unbound apply: the three files agree, but there is no plan-stage record
  for the unit. So no one checked the plan before it was applied. The note
  says that the binding check fails for this reason. (The binding check
  compares the applied plan with the plan the plan stage checked.)

Each attempt writes its own note in the unit's ``refused-attempts/`` folder. A note is
named by a digest of its content, so a later note never replaces an earlier
one. A digest is a fingerprint of a file's content. Each note says who ran
post-deploy, when, and which files it was given. When there is a record, the
note also names its run and the record's digest.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.assertions import APPLIED_PLAN_MATCHES_ID
from iltero_schemas.canonical import canonical_bytes, digest_of, now_rfc3339_milliseconds
from iltero_schemas.models.common.base import API_VERSION

from iltero.assurance.adapters._io import load_json
from iltero.assurance.artifacts.writer import artifact_name
from iltero.assurance.iac.settled import STATE_NOT_READ
from iltero.assurance.run.layout import OutLayout
from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import create_new, ensure_output_dir
from iltero.core.subprocess import sanitize_tool_output
from iltero.version import __version__

# The kinds of the two notes a post-deploy stage leaves when it cannot record an apply.
REFUSED_KIND = "PostDeployRefusal"
UNBOUND_KIND = "UnboundApply"
REFUSED_PREFIX = "post-deploy-refused"
UNBOUND_PREFIX = "unbound-apply"
# The reason the binding check fails for an unbound apply: there was no checked plan to compare with.
PLAN_UNBOUND = "plan_unbound"
# The longest message a note keeps. Real messages are much shorter.
_MESSAGE_CAP = 2000
# A note is private, like every file a command writes.
NOTE_MODE = 0o600
# A note is a few kilobytes. The cap only stops a wrong file from being read whole.
MAX_NOTE_BYTES = 64 * 1024


@dataclass(frozen=True)
class NotedFile:
    """A file a note names. A note keeps the name of a file given to post-deploy, and its digest in the form the run
    names it by: keyed in a run the server opened, ``None`` in a local run."""

    name: str
    digest: str | None

    @classmethod
    def of(cls, path: Path, digest: str | None) -> NotedFile:
        return cls(path.name, digest)


@dataclass(frozen=True)
class NoteFacts:
    """What every note says about the attempt, whatever stopped it."""

    applied_plan: NotedFile
    apply_log: NotedFile
    # ``None`` when the pipeline said the state after the apply could not be read. The note then names the state with
    # the marker a record uses for it.
    state: NotedFile | None
    # Who ran post-deploy. This is the same executor block that every event carries.
    executor: dict[str, Any]
    # The applied plan's digest, and the version of the rule that computed it.
    plan_digest: dict[str, str]
    # When the apply started and ended, from the log. ``None`` when the log shows no operation.
    timing: dict[str, Any] | None
    # The run and the record's digest. ``None`` when there is no record.
    record: dict[str, str] | None

    def as_dict(self) -> dict[str, Any]:
        files = (("applied_plan", self.applied_plan), ("apply_log", self.apply_log), ("state", self.state))
        return {
            "inputs": {name: _noted(noted) for name, noted in files},
            "executor": self.executor,
            "applied_plan": self.plan_digest,
            "apply_timing": self.timing,
            "record": self.record,
        }


def _noted(noted: NotedFile | None) -> dict[str, Any]:
    """A noted file by its name and digest, which is ``None`` in a local run. A state that was not read is
    named by the record's marker for it."""
    if noted is None:
        return STATE_NOT_READ.model_dump(mode="json")
    return {"name": noted.name, "digest": noted.digest}


def _name(prefix: str, document: dict[str, Any]) -> str:
    return f"{prefix}-{artifact_name(digest_of(document))}.json"


def _note(layout: OutLayout, prefix: str, kind: str, facts: NoteFacts, body: dict[str, Any]) -> Path:
    document = {
        "apiVersion": API_VERSION,
        "kind": kind,
        "unit": layout.unit,
        "written_at": {"value": now_rfc3339_milliseconds(), "source": "runner_clock"},
        "written_by": {"tool": "iltero", "version": __version__},
        **facts.as_dict(),
        **body,
    }
    path = ensure_output_dir(layout.refused_attempts_dir) / _name(prefix, document)
    create_new(path, canonical_bytes(document), mode=NOTE_MODE)
    return path


def write_refused(layout: OutLayout, facts: NoteFacts, check: str, message: str) -> Path:
    """Write a refusal note. It names the check that failed. The record is not changed.

    Every hidden address in ``message`` must already be masked.
    """
    body = {"check": {"id": check, "message": sanitize_tool_output(message, cap=_MESSAGE_CAP)}}
    return _note(layout, REFUSED_PREFIX, REFUSED_KIND, facts, body)


def write_unbound(layout: OutLayout, facts: NoteFacts) -> Path:
    """Write an unbound-apply note. The binding check fails, because no plan was checked before the apply."""
    body = {
        "check": {"id": PLAN_UNBOUND, "message": "no plan-stage record for this unit"},
        "binding": {
            "assertion": APPLIED_PLAN_MATCHES_ID,
            "status": "fail",
            "status_reason": PLAN_UNBOUND,
        },
    }
    return _note(layout, UNBOUND_PREFIX, UNBOUND_KIND, facts, body)


def _refusal_of_run(path: Path, run_id: str) -> bool:
    """Whether ``path`` is a refusal note this CLI wrote about the record of ``run_id``, unchanged since."""
    try:
        document = load_json(path, max_bytes=MAX_NOTE_BYTES, required_keys=("apiVersion", "kind")).document
    except InvalidInputError:
        return False
    record = document.get("record")
    return (
        (document["apiVersion"], document["kind"]) == (API_VERSION, REFUSED_KIND)
        and path.name == _name(REFUSED_PREFIX, document)
        and isinstance(record, dict)
        and record.get("run_id") == run_id
    )


def refusals_of(layout: OutLayout, run_id: str) -> list[Path]:
    """The refusal notes that earlier post-deploy attempts left for the record of ``run_id``.

    Only a note that still matches the digest in its name, and that names this
    run, is returned. Anything else in the folder is ignored: an unbound-apply
    note (written before there was a record), a note about another run, or a
    file this CLI did not write.
    """
    if not layout.refused_attempts_dir.is_dir():
        return []
    candidates = sorted(layout.refused_attempts_dir.glob(f"{REFUSED_PREFIX}-sha256-*.json"))
    return [path for path in candidates if path.is_file() and _refusal_of_run(path, run_id)]
