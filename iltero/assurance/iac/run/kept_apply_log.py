"""The copy of the apply log's reading that the post-deploy stage keeps.

An error's summary is a provider's own words, so it can repeat a secret. The
CLI also cleans a summary. It replaces control characters and cuts the text to
the length it keeps. A secret with a line break in it, or one the cut goes
through, would no longer be recognised after that. So the CLI first finds the
summaries that redaction hides as the provider wrote them, and cleans only the
others.

Only the state after the apply says which values made during the apply are
sensitive. When the state was not read, the CLI hides every summary.
"""

from __future__ import annotations

from functools import partial
from pathlib import Path
from typing import Any

from iltero_schemas.models.common.assertion import CONTROL_CHARACTERS
from iltero_schemas.redaction.common.apply import Redacted
from iltero_schemas.redaction.common.marks import Mark
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.adapters._io import MAX_FIELD_CHARS
from iltero.assurance.artifacts.writer import ARTIFACT_SUBJECT, redact_document
from iltero.assurance.iac.run.post_deploy_checks import Applied


def kept_apply_log(applied: Applied, policy: RedactionPolicy, source: Path) -> Redacted:
    """The apply log's reading as the record keeps it. ``source`` names the log in a refusal."""
    reading: dict[str, Any] = applied.log.as_dict()
    redacted = partial(
        redact_document,
        marks=() if applied.state is not None else _every_summary(reading),
        anchors=(),
        known_sensitive=applied.sensitive_values,
        names=(),
        policy=policy,
        subject=ARTIFACT_SUBJECT,
        what=str(source),
    )
    as_written = redacted(reading).tree["diagnostics"]
    # A summary to hide goes in as the provider wrote it, so the last redaction hides it and its report says why. The
    # report also names the redacted copy by its digest, so nothing changes that copy afterwards.
    diagnostics = [
        {**diagnostic, "summary": _cleaned(diagnostic["summary"])} if isinstance(seen["summary"], str) else diagnostic
        for diagnostic, seen in zip(reading["diagnostics"], as_written, strict=True)
    ]
    return redacted({**reading, "diagnostics": diagnostics})


def _every_summary(reading: dict[str, Any]) -> list[Mark]:
    """A mark that hides each summary, since nothing says whether it holds a sensitive value."""
    return [
        Mark(("diagnostics", index, "summary"), "sensitivity_unknown", declared_sensitive=False)
        for index in range(len(reading["diagnostics"]))
    ]


def _cleaned(summary: str) -> str:
    """The summary cut to the length the CLI keeps, with no terminal control sequence left."""
    return CONTROL_CHARACTERS.sub("\ufffd", summary[:MAX_FIELD_CHARS])
