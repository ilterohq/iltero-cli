"""Every place that reads a record's events says what a runtime check's record, which lists none, gets there.

A runtime check's record keeps its evaluations in files and lists no event (``events`` is null). Code that reads a
record's events reads them with ``listed_events``, which refuses a runtime check's record, or with
``events_if_listed``, which gives none for it. No module reads ``car.events`` itself, and only the modules named below
read ``document["events"]``. Each module that reads either way is named here, with the rule that replaces it for a
runtime check or the reason it needs none, and the tests that show the rule.
"""

from __future__ import annotations

import ast
import re

import pytest

from tests.source_rules import PACKAGE, ROOT

TESTS = ROOT / "tests"
LIST_READERS = re.compile(r"\.(listed_events|events_if_listed)\b")
# A direct read of the field, in any form: ``car.events``, ``record.car.events`` and so on, including a truthiness read.
FIELD_READ = re.compile(r"\b(car|record)\.events\b")
DOCUMENT_READ = re.compile(r"\bdocument(\[\"events\"\]|\.get\(\"events\"\))")
# The modules that may read the field or the document itself: the one that builds records, and the one that gives the
# readers their answer for a runtime check's record.
DEFINES = {"assurance/car/build.py", "assurance/car/record_evaluations.py"}

NOT_A_RUNTIME_CHECK = "none needed: this reader is of a record of an image or of an IaC change that applies a plan"
NO_POLICY_ENGINE = "none needed: a runtime check runs no policy engine, so it has no evaluation to compare"
ROWS = "replaced by the rows of the record"

# Module (path under ``iltero``) -> (what a runtime check's record gets there, the tests that show it).
READERS_OF_EVENTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "assurance/car/checks_only_a_server_decides.py": (
        "none needed: a runtime check has no plan stage, so it leaves no check open for a server",
        ("test_a_record_with_no_plan_stage_gives_none",),
    ),
    "assurance/car/kept_bundles.py": (
        "none needed: a runtime check runs no policy engine, so no evaluation names a bundle this CLI packed. "
        "The contract checks a served bundle against the rows",
        ("test_a_runtime_record_names_no_bundle_this_cli_packed",),
    ),
    "assurance/car/kept_inputs.py": (NO_POLICY_ENGINE, ()),
    "assurance/car/kept_files.py": (
        NO_POLICY_ENGINE,
        ("test_runtime_kept_files_hand_the_contract_the_served_and_unresolved_documents",),
    ),
    "assurance/car/replay.py": (
        "the evaluations are read from the files of the record, once, and counted from there",
        (
            "test_replay_of_a_runtime_record_does_not_say_it_carries_no_evaluation",
            "test_the_evaluations_of_a_runtime_record_are_counted_from_its_files_and_the_record_lists_no_event",
        ),
    ),
    "assurance/car/report/collect.py": (
        "the report lists the evaluations the record lists itself, and says how many more the files hold",
        (
            "test_the_full_report_of_a_runtime_record_says_the_list_of_findings_is_partial_beside_the_list",
            "test_the_report_of_a_runtime_record_lists_only_the_evaluations_the_record_lists",
            "test_a_record_that_lists_some_of_the_evaluations_that_did_not_pass_says_how_many",
        ),
    ),
    "assurance/car/report/environment.py": (NO_POLICY_ENGINE, ()),
    "assurance/car/report/postponed.py": (
        "none needed: a runtime check has no plan stage, so no check is postponed",
        (),
    ),
    "assurance/car/report/scanners.py": (
        f"{ROWS}: the scanners that decided a check are the rows' scanners",
        (
            "test_readers_of_row_events_read_only_what_the_rows_fill",
            "test_a_required_scanner_that_decided_a_runtime_check_is_not_said_to_have_decided_none",
        ),
    ),
    "assurance/car/report/summary.py": (
        "the summary lists the evaluations the record lists itself and counts from the rows",
        (
            "test_the_report_of_a_runtime_record_lists_only_the_evaluations_the_record_lists",
            "test_the_headings_of_the_summary_of_a_runtime_record_count_from_its_rows_when_the_list_is_cut",
        ),
    ),
    "assurance/car/stage_inputs.py": (NO_POLICY_ENGINE, ()),
    "assurance/car/evaluator_note.py": (
        "a record that holds evaluations is not said to hold no assertion, whatever it lists",
        (
            "test_a_record_that_lists_no_event_evaluates_nothing_only_when_its_count_is_zero",
            "test_the_claims_of_a_runtime_record_do_not_say_it_has_no_assertions",
        ),
    ),
    "assurance/car/verify.py": (
        f"{ROWS}: the index names the assertions of the rows, and the stage names no events file",
        (
            "test_readers_of_row_events_read_only_what_the_rows_fill",
            "test_record_verify_accepts_the_record_and_a_changed_kept_file_is_refused",
        ),
    ),
    "assurance/iac/car/binding.py": (NOT_A_RUNTIME_CHECK, ()),
    "assurance/iac/run/settling.py": (NOT_A_RUNTIME_CHECK, ()),
    "assurance/image/build/record_checks.py": (NOT_A_RUNTIME_CHECK, ()),
    "assurance/image/deploy/report.py": (NOT_A_RUNTIME_CHECK, ()),
    "assurance/image/deploy/vulnerability_notes.py": (NOT_A_RUNTIME_CHECK, ()),
}

# The modules that read the record's events as documents, and why that is right for a runtime check's record.
READERS_OF_EVENT_DOCUMENTS: dict[str, str] = {
    "assurance/car/replay.py": "reads only the stages that have a check to run again, and a runtime stage has none",
    "assurance/car/verify.py": "reads it for a stage that names an events file, and a runtime stage names none",
    "cloud/submit.py": "refuses a runtime check's record before it reads them",
}


def _found(pattern: re.Pattern[str]) -> set[str]:
    found: set[str] = set()
    for path in PACKAGE.rglob("*.py"):
        relative = path.relative_to(PACKAGE).as_posix()
        if relative not in DEFINES and "_vendor" not in path.parts and pattern.search(path.read_text("utf-8")):
            found.add(relative)
    return found


def _test_names() -> set[str]:
    names: set[str] = set()
    for path in TESTS.rglob("test_*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names |= {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    return names


def test_every_module_that_reads_a_records_events_says_what_a_runtime_checks_record_gets_there() -> None:
    assert _found(LIST_READERS) == set(READERS_OF_EVENTS)


def test_no_module_reads_the_events_field_of_a_record_itself() -> None:
    assert _found(FIELD_READ) == set()


def test_only_the_named_modules_read_the_events_of_the_record_document() -> None:
    assert _found(DOCUMENT_READ) - DEFINES == set(READERS_OF_EVENT_DOCUMENTS)


@pytest.mark.parametrize("module", sorted(READERS_OF_EVENTS))
def test_each_rule_that_replaces_a_reader_of_events_has_its_test(module: str) -> None:
    outcome, tests = READERS_OF_EVENTS[module]
    assert outcome
    assert outcome.startswith("none needed") or tests, "a replaced reader names the tests of its replacement"
    assert set(tests) <= _test_names()


@pytest.mark.parametrize(
    "module", sorted(m for m, (outcome, _) in READERS_OF_EVENTS.items() if outcome == NOT_A_RUNTIME_CHECK)
)
def test_a_module_for_records_that_are_not_a_runtime_checks_reads_events_with_the_reader_that_refuses_one(
    module: str,
) -> None:
    assert "events_if_listed" not in (PACKAGE / module).read_text(encoding="utf-8")
