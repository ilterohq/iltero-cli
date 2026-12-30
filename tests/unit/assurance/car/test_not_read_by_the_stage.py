"""A pre-deploy stage whose checks read no input keeps a marker that says so, and every reader words it as such.

This writer always reads an input at pre-deploy, so these records come from another writer. Each reader must still
say that no check read the part, not that the server could not supply it.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.car.commit_review import COMMIT_REVIEW_NOT_READ, commit_review_line
from iltero.assurance.car.completeness import AUTHORIZATION_APPROVALS_NOT_READ, authorization
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import APPROVALS_NOT_READ, COMMITS_REVIEWED_NOT_READ, build_report
from iltero.assurance.car.verified import verify_record
from iltero.assurance.server_reply import NOT_READ
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.conftest import with_pre_deploy_stage
from tests.unit.assurance.car.test_commit_review import _uncertain


def _not_read(recorded: Path) -> tuple[Record, Record]:
    """The recorded run, and the same run as if the server had opened it and its pre-deploy stage had read neither
    approvals nor a review."""
    record = load_record(recorded / "units" / "root")
    kept = record.car.stages[Stage.PLAN].model_copy(update={"approvals": NOT_READ, "commit_review": NOT_READ})
    return record, dataclasses.replace(record, car=with_pre_deploy_stage(record.car, kept))


def test_the_lines_say_no_check_read_the_approvals_or_the_review(recorded: Path) -> None:
    _, changed = _not_read(recorded)
    assert authorization(changed.car) == AUTHORIZATION_APPROVALS_NOT_READ
    assert commit_review_line(changed.car) == COMMIT_REVIEW_NOT_READ


def test_the_report_says_what_no_check_read(recorded: Path) -> None:
    record, changed = _not_read(recorded)
    items = _uncertain(
        build_report(
            changed,
            verify_record(
                record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
            ),
            list_names=False,
        )
    )
    assert APPROVALS_NOT_READ in items and COMMITS_REVIEWED_NOT_READ in items
