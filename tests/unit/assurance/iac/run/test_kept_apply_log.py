"""The copy of the apply log's reading that post-deploy keeps: a provider's words, redacted, then cleaned and cut."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.redaction.common.apply import Redacted

from iltero.assurance.adapters._io import MAX_FIELD_CHARS
from iltero.assurance.iac.run.kept_apply_log import kept_apply_log
from tests.unit.assurance.iac.run.test_post_deploy_checks import POLICY, _applied

SECRET = "made-up-first-part\nmade-up-second-part"


def _kept(tmp_path: Path, summary: str) -> Redacted:
    """The kept reading of a log whose one error says ``summary``, when only the state marks ``SECRET`` sensitive."""
    applied = _applied(tmp_path, "errored")
    assert applied.state is not None
    (diagnostic, *_) = applied.log.diagnostics
    log = dataclasses.replace(applied.log, diagnostics=(dataclasses.replace(diagnostic, summary=summary),))
    reading = dataclasses.replace(applied.state.reading, sensitive_values=(SECRET,))
    state = dataclasses.replace(applied.state, reading=reading)
    return kept_apply_log(dataclasses.replace(applied, log=log, state=state), POLICY, tmp_path / "apply.ndjson")


@pytest.mark.parametrize(
    "before", ["", "w" * (MAX_FIELD_CHARS - 25)], ids=["with a line break in it", "where the summary is cut"]
)
def test_a_summary_that_repeats_a_secret_is_hidden_whole(tmp_path: Path, before: str) -> None:
    kept = _kept(tmp_path, f"{before} could not store {SECRET}")
    summary = kept.tree["diagnostics"][0]["summary"]
    assert summary["__redacted"] is True and summary["reason"] == "sensitive_value_reuse"
    assert [entry["path"] for entry in kept.report.redacted] == [["diagnostics", 0, "summary"]]


def test_every_summary_is_hidden_when_the_state_was_not_read(tmp_path: Path) -> None:
    """Without the state, nothing says which values made during the apply are sensitive."""
    applied = dataclasses.replace(_applied(tmp_path, "errored"), state=None)
    (written,) = applied.log.diagnostics
    kept = kept_apply_log(applied, POLICY, tmp_path / "apply.ndjson")
    (diagnostic,) = kept.tree["diagnostics"]
    assert diagnostic["summary"]["__redacted"] is True
    assert diagnostic["summary"]["reason"] == "sensitivity_unknown"
    assert (diagnostic["severity"], diagnostic["address"]) == (written.severity, written.address)
    assert [entry["path"] for entry in kept.report.redacted] == [["diagnostics", 0, "summary"]]


def test_a_summary_is_cut_and_loses_its_control_characters(tmp_path: Path) -> None:
    kept = _kept(tmp_path, "\x1b]0;x\x07" + "s " * 2000)
    summary = kept.tree["diagnostics"][0]["summary"]
    assert len(summary) == MAX_FIELD_CHARS and "\x1b" not in summary and "\x07" not in summary
    # The report still names the copy that is kept.
    assert kept.report.subject["digest"] == digest_of(kept.tree)
