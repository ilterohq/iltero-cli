"""The checks of a stage that did not pass, named by subject and assertion title, failures first."""

from __future__ import annotations

from typing import Any

import pytest
from iltero_schemas.models.common.assertion import TargetKind

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.context.subjects import resource_identity, subject_block, subject_ref, unit_subject_identity
from iltero.assurance.evaluation.compile import CompiledSet, compile_all
from iltero.assurance.run.explain import RULE_REASON
from iltero.assurance.run.findings import failures_by_subject, findings_of, undecided_by_reason
from tests.conftest import STARTER_FILES

BACKUPS = "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS"


@pytest.fixture(scope="module")
def compiled() -> CompiledSet:
    return compile_all(load_assertions(STARTER_FILES).assertions, (), ())


def _resource(address: str) -> dict[str, Any]:
    identity = resource_identity("terraform_address", address, unit="root")
    return subject_block(subject_ref(TargetKind.RESOURCE, [identity]), [identity])


def _event(status: str, subject: dict[str, Any], *, reason: str | None = None, **evaluation: Any) -> dict[str, Any]:
    return {
        "assertion": {"id": BACKUPS, "version": "1.0.0"},
        "subject": subject,
        "evaluation": {"status": status, "status_reason": reason, "status_detail": None, **evaluation},
    }


def test_a_pass_and_a_check_that_did_not_apply_are_not_findings(compiled: CompiledSet) -> None:
    events = [
        _event("pass", _resource("a.b")),
        _event("not_applicable", _resource("a.b"), reason="no_subject_in_scope"),
    ]
    assert findings_of(events, compiled) == []


def test_a_failure_names_its_resource_its_assertion_title_and_what_was_found(compiled: CompiledSet) -> None:
    observed = {"clause": "assert", "status": "false", "op": "greater_than_or_equal"}
    predicate = {**observed, "path": "resource.after.backup_retention_period", "actual": 3, "expected": 7}
    event = _event("fail", _resource("aws_db_instance.payments"), observations={"predicates": [predicate]})
    (finding,) = findings_of([event], compiled)
    title = next(a.title for a in compiled.assertions if a.id == BACKUPS)
    assert finding.as_dict() == {
        "status": "fail",
        "subject": "aws_db_instance.payments",
        "assertion": BACKUPS,
        "title": title,
        "why": ["backup_retention_period is 3. It must be at least 7."],
        "reason": None,
        "detail": None,
        "remediation": next(a.remediation for a in compiled.assertions if a.id == BACKUPS),
    }


def test_an_undecided_check_carries_its_reason_code_and_sentence(compiled: CompiledSet) -> None:
    event = _event("unknown", _resource("a.b"), reason="known_after_deploy")
    (finding,) = findings_of([event], compiled)
    assert finding.reason == "known_after_deploy"
    assert finding.why == ("A value it reads is only known after the deployment.",)


def test_failures_come_before_undecided_checks(compiled: CompiledSet) -> None:
    events = [_event("error", _resource("a.b"), reason="timeout"), _event("fail", _resource("c.d"), reason=None)]
    assert [finding.status for finding in findings_of(events, compiled)] == ["fail", "error"]


def test_a_change_is_named_by_its_kind_and_unit(compiled: CompiledSet) -> None:
    identity = unit_subject_identity("network")
    change = subject_block(subject_ref(TargetKind.CHANGE, [identity]), [identity])
    (finding,) = findings_of([_event("fail", change, reason=None)], compiled)
    assert finding.subject == "change network"


def test_a_check_written_by_hand_shows_its_policys_reason(compiled: CompiledSet) -> None:
    """Only a compiled check that asks every part to hold has its comparisons worded."""
    predicate = {"clause": "assert", "status": "false", "op": "equal", "path": "x", "actual": 1, "expected": 2}
    event = _event("fail", _resource("a.b"), observations={"predicates": [predicate]}, reason=None)
    event["assertion"]["id"] = "ACME.HAND_WRITTEN"
    event["evaluation"]["policy_reason"] = "the policy's own words"
    (finding,) = findings_of([event], compiled)
    assert finding.why == (f"{RULE_REASON}the policy's own words",)


def test_every_text_in_a_finding_is_made_plain(compiled: CompiledSet) -> None:
    """A finding is kept on one line with no control character. Its text is otherwise as written: ``::/0`` stays."""
    event = _event("error", _resource("a.b"), reason="timeout", status_detail="line one\n\x1b[2Jno ::/0 ##[x]")
    (finding,) = findings_of([event], compiled)
    assert finding.detail == "line one [2Jno ::/0 ##[x]"


def test_findings_are_grouped_for_display(compiled: CompiledSet) -> None:
    events = [
        _event("fail", _resource("b.b"), reason=None),
        _event("fail", _resource("a.a"), reason=None),
        _event("fail", _resource("b.b"), reason=None),
        _event("unknown", _resource("a.a"), reason="known_after_deploy"),
        _event("error", _resource("c.c"), reason="timeout"),
        _event("unknown", _resource("c.c"), reason="known_after_deploy"),
    ]
    recorded = [finding.as_dict() for finding in findings_of(events, compiled)]
    assert [(subject, len(group)) for subject, group in failures_by_subject(recorded)] == [("a.a", 1), ("b.b", 2)]
    undecided = undecided_by_reason(recorded)
    assert [(why, [f["subject"] for f in group]) for why, group in undecided] == [
        ("A value it reads is only known after the deployment.", ["a.a", "c.c"]),
        ("It did not finish in time.", ["c.c"]),
    ]


def test_a_failure_a_scanner_reported_names_the_scanner(compiled: CompiledSet) -> None:
    """An accepted scanner result records no comparison and no reason, so the finding names who reported it."""
    event = _event("fail", _resource("a.b"), reason=None, observations=None)
    event["evaluation"]["reason"] = None
    event["provenance"] = {"evaluator": {"engine": "checkov", "version": "3.2.0"}}
    (finding,) = findings_of([event], compiled)
    assert finding.why == ("checkov 3.2.0 reported this assertion as failed.",)


def test_a_failure_with_nothing_to_say_still_says_so(compiled: CompiledSet) -> None:
    event = _event("fail", _resource("a.b"), reason=None, observations=None)
    event["evaluation"]["reason"] = None
    event["provenance"] = {"evaluator": {"engine": "opa", "version": "1.0.0"}}
    (finding,) = findings_of([event], compiled)
    assert finding.why == ("The assertion failed, and its policy gave no reason.",)


def test_a_failure_carries_the_assertions_suggested_action(compiled: CompiledSet) -> None:
    (finding,) = findings_of([_event("fail", _resource("a.b"), reason=None)], compiled)
    assert finding.remediation == "Set backup_retention_period to 7 or more."


def test_a_check_that_could_not_be_decided_suggests_nothing(compiled: CompiledSet) -> None:
    (finding,) = findings_of([_event("unknown", _resource("a.b"), reason="known_after_deploy")], compiled)
    assert finding.remediation is None


@pytest.mark.parametrize(
    ("named", "said"),
    [
        (
            {"id": "ex-1", "file_digest": "sha256:" + "1" * 64},
            "The project's exception ex-1 explains this suppression. It is the project's own statement. The "
            "record holds no approval of it from outside the project. The CLI used the runner's clock to decide that "
            "it is in force.",
        ),
        (None, "No exception of the project's own covers this suppression."),
    ],
    ids=["an exception covers it", "none covers it"],
)
def test_a_suppressed_result_says_which_exception_explains_it_or_that_none_does(
    compiled: CompiledSet, named: dict[str, str] | None, said: str
) -> None:
    """The result stays undecided either way. An auditor most wants to see a suppression nothing explains."""
    event = _event("not_evaluated", _resource("a.b"), reason="suppressed_in_source")
    event["provenance"] = {"evaluator": {"engine": "checkov", "local_exception": named}}
    (finding,) = findings_of([event], compiled)
    assert finding.why[-1] == said
