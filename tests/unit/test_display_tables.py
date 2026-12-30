"""Every value the contract or the server can give has words in the table that shows it, so no raw code is shown."""

from __future__ import annotations

from typing import Any, get_args

import pytest
from iltero_schemas.models.common.car import OutOfScopeReason, RecordRun
from iltero_schemas.models.common.coverage import STATUSES, VerdictReason, VerdictValue
from iltero_schemas.models.common.coverage_parts import SubjectsInScope
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.common.evidence_status import EvidenceStatus
from iltero_schemas.models.common.fields import Action
from iltero_schemas.models.common.run_statement_gaps import RecordNotCheckedReason

from iltero.assurance.car.report import words
from iltero.assurance.run import result
from iltero.cloud.models.run_close import MissingDocument, NotEvaluatedAssertion
from iltero.commands.platform import close, close_gaps


def _field(model: Any, name: str) -> set[str]:
    """The values a model's literal field may hold."""
    return set(get_args(model.model_fields[name].annotation))


VERDICTS = set(get_args(VerdictValue))
REASONS = {reason for kind in get_args(VerdictReason) for reason in get_args(kind)}

TABLES = {
    "evidence words": (words.EVIDENCE_WORDS, _field(EvidenceStatus, "value")),
    "stages left out": (words.LEFT_OUT_BECAUSE, set(get_args(OutOfScopeReason))),
    "run opened by": (words.RUN_OPENED_BY, _field(RecordRun, "opened_by")),
    "subjects counted from": (words.SUBJECTS_COUNTED_FROM, _field(SubjectsInScope, "counted_from")),
    "planned actions": (words.PLANNED_ACTIONS, set(get_args(Action))),
    "executor types": (words.EXECUTOR_TYPES, _field(Executor, "type")),
    "result marks": (result.MARKS, VERDICTS),
    "result counts": (result.ENDED, set(STATUSES) | {"postponed"}),
    "close reasons": (close.REASONS, _field(NotEvaluatedAssertion, "reason")),
    "close missing": (close.MISSING, _field(MissingDocument, "reason")),
    "close documents": (close.DOCUMENTS, _field(MissingDocument, "document")),
    "close records not checked": (close_gaps.NOT_CHECKED, set(get_args(RecordNotCheckedReason))),
}


@pytest.mark.parametrize("name", sorted(TABLES))
def test_the_table_has_words_for_every_value_and_no_other(name: str) -> None:
    table, values = TABLES[name]
    assert set(table) == values


def test_every_verdict_that_asks_something_of_the_reader_says_what() -> None:
    """Each verdict but a met one has a next step, and so does a met stage that checked nothing. An incomplete
    verdict's is chosen by its reason."""
    assert set(result.NEXT) == VERDICTS - {"met", "incomplete"} | REASONS | {result.NOTHING_REQUIRED}


def test_the_words_the_contract_owns_are_never_kept_in_the_cli_s_own_tables() -> None:
    """The contract words every result status, verdict and trust level; a table of the CLI's own would drift."""
    for name in ("STATUS_WORDS", "VERDICT_WORDS", "VERDICT_MEANINGS", "TRUST_LEVELS", "TRUST_REASONS"):
        assert not hasattr(words, name), name
