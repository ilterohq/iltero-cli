"""Gather what a record says into a report that answers five questions.

What change was evaluated? What was checked? What happened? Does the
evidence match? What remains uncertain? Each answer comes from the record
and from verifying it, never from anything outside the record.

Every report opens with what integrity does not show: it is not
authorization. A record this version writes is not signed, so verification
shows only that its files agree with each other. A record that fails
verification says so first, in its title and in its first notice, and
nothing it says is established.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, StageRecord
from iltero_schemas.models.common.coverage import every_required_check_made
from iltero_schemas.models.common.coverage_gaps import (
    CHECKED_AFTER_DEPLOYMENT,
    SCANNER_RESULT_NOT_REQUIRED,
    VALUE_ONLY_A_SERVER_SUPPLIES,
    count_of,
    postponed_count,
)
from iltero_schemas.models.common.event import OpaEvaluator
from iltero_schemas.models.common.evidence_status import OPEN_CHECKS_REASON, VALUE_ONLY_A_SERVER_SUPPLIES_REASON
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from iltero_schemas.models.common.verification_results import COMMIT_REVIEW_RESULTS
from iltero_schemas.models.iac.postponed_checks import open_postponed_checks

from iltero.assurance.car.checks_only_a_server_decides import assertions_named, recorded_checks_only_a_server_decides
from iltero.assurance.car.completeness import gap_causes
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.not_given import files_not_given_words
from iltero.assurance.car.record_evaluations import listed_event_documents
from iltero.assurance.car.record_package import MANIFEST_FILE
from iltero.assurance.car.report.activities.registry import activity_report
from iltero.assurance.car.report.assertions import stage_assertions
from iltero.assurance.car.report.display import (
    compliance_sentence,
    property_result_sentence,
    verdict_sentence,
    verdict_word,
)
from iltero.assurance.car.report.evidence import evidence_section
from iltero.assurance.car.report.model import Items, Report, Section
from iltero.assurance.car.report.postponed import postponed_section, settled_sentence, undecided_count
from iltero.assurance.car.report.scanners import incomplete_reports
from iltero.assurance.car.report.sections import (
    change_section,
    checked_section,
    happened_section,
    without_a_subject,
)
from iltero.assurance.car.report.text import plain
from iltero.assurance.car.report.words import (
    OUT_OF_SCOPE_REASONS,
    gap_sentence,
    ordered,
    stage_name,
    words,
)
from iltero.assurance.car.verified import VerifyReport
from iltero.assurance.car.vulnerability_notes import vulnerability_notes
from iltero.assurance.run.explain import plural, sentence
from iltero.core.exceptions import UsageError

INTEGRITY_IS_NOT_AUTHORIZATION = (
    "Evidence integrity is not deployment authorization. Verification does not show that every approval was "
    "legitimate, or that no deployment happened outside this record."
)
# A record that no run statement signs for: its own digests are all verification can check.
UNSIGNED = (
    "This record is not signed. Verification shows only that its files agree with each other. Anyone who can "
    "edit the record can recompute its digests, so verification cannot show that the record is unchanged or "
    "where it came from."
)
FAILED = "This record failed verification: {problems}. Nothing in this report is established."
# A record the contract could not decide because something was not given.
NOT_DECIDED = (
    "This record could not be verified: {cause}. {rest} Nothing in this report is established. "
    "It shows what the record says."
)
UNCERTAIN_AFTER_A_FAILURE = "Verification failed. Nothing in this report is established."
UNCERTAIN_WHEN_NOT_CHECKED = "Verification could not be decided. Nothing in this report is established."
NOT_DECIDED_UNCERTAIN = "Verification could not be decided. {rest} Nothing in this report is established."
NOT_GIVEN_ITEM = "{files} not given:"
NOT_GIVEN_BY_THE_CONTRACT = "{cause}. {first}"
# A record a run statement that holds lists: the statement, not the record, vouches for it.
SIGNED = (
    "A run statement lists this record. The run statement is signed with a key of {server}, according to the signing "
    "keys file you gave. The statement vouches for what the server held the run to and accepted. What the runner "
    "reported is still only the runner's word."
)
NO_FRAMEWORK = compliance_sentence()
MEMORY_NOT_ENFORCED = "The evaluator ran on a platform that could not enforce its memory limit."
NO_APPROVAL = "No approval is recorded. The server reported no approval for this change."
APPROVALS_UNKNOWN = (
    "No approval is recorded, and whether the change was approved is unknown. Either no pre-deploy check read "
    "a reply from a server, or the server could not supply the approvals."
)
COMMITS_REVIEWED_UNKNOWN = (
    "The record does not show whether the commits the change ships were reviewed. Either no pre-deploy check read "
    "a reply from a server, or the server could not read a commit review."
)
NO_COMMIT_REVIEW = "No commit review is recorded. The pre-deploy stage kept none."
APPROVALS_NOT_READ = "No approval is recorded. No pre-deploy check read the approvals."
# What a pre-deploy stage that keeps the details of the job that applies the change as unknown leaves open.
APPLY_JOB_UNKNOWN = (
    "The server did not supply the details of the job that applies the change. So the record does not show:"
)
# The list under that line.
APPLY_JOB_NOT_SHOWN = (
    "how old the plan was when that job ran",
    "whether the approvals were given after the plan was accepted",
    "whether that job received the saved plan file the plan stage checked",
    "whether the plan that job reports it rendered is the plan the plan stage checked",
    "whether the checked plan is the one the server accepted for this run",
)
COMMITS_REVIEWED_NOT_READ = (
    "The record does not show whether the commits the change ships were reviewed. No pre-deploy check read the "
    "commit review."
)
# What remains uncertain about a commit review, by the state the verification report gives its outcome.
REVIEW_UNCERTAIN: Final[Mapping[str, str]] = {
    "failed": "The server did not find every commit the change ships reviewed. The Commit review line says why.",
    "could_not_decide": (
        "The server did not decide whether every commit the change ships was reviewed. The Commit review line says why."
    ),
    "not_performed": (
        "The server did not check whether the commits the change ships were reviewed. The Commit review line says why."
    ),
}
# Said after a missing pre-deploy stage, so that the missing approval is not a separate line.
NO_APPROVAL_STAGE = "Approvals are recorded at that stage, so none is recorded."


# The verification property about the check made after deployment.
AFTER_DEPLOYMENT: Final = "check_after_deployment"
# Where the report lists every reason the evidence has gaps.
GAPS_LISTED: Final = '"What remains uncertain?" lists every gap.'


def _only_a_server_sentence(car: CAR) -> str | None:
    """Which checks a local plan stage left open because only a server decides them, and how many others it could not
    decide. ``None`` when there is none of the first."""
    checks = recorded_checks_only_a_server_decides(car)
    if not checks:
        return None
    requires = "it requires" if len(checks) == 1 else "they require"
    said = (
        f"The plan stage could not decide {plural(len(checks), 'check', 'checks')}, because {requires} a value that "
        f"only a server supplies. {assertions_named(check.assertion for check in checks)}"
    )
    coverage = car.stages[Stage.PLAN].coverage
    others = coverage.status_counts["unknown"] - postponed_count(coverage.gaps) - len(checks)
    # An edited record can count fewer undecided checks than its evaluations show, and its report still says so.
    if others <= 0:
        return said
    return f"{said} It could not decide {plural(others, 'other check', 'other checks')} either."


def _status(car: CAR, held: bool, *, not_decided: str | None, confirmed: bool) -> str:
    verdict = car.verdict
    # The verdict's reason is the sentence that follows, so the verdict is named without it.
    found = verdict_sentence(verdict.value, verdict.reason, in_sentence=verdict.stage is not None)
    where = f"At the {stage_name(verdict.stage).lower()} stage, {found}" if verdict.stage else found
    stated = f"Verdict: {verdict_word(verdict.value, in_sentence=True)}. {sentence(where)}"
    settled = settled_sentence(car)
    if settled is not None:
        stated = f"{stated} {settled}"
    open_checks = open_postponed_checks(car)
    if open_checks:
        # A postponed check is not a pass, whatever the verdict says: it is still open.
        waiting = plural(open_checks, "check is", "checks are")
        stated = f"{stated} {waiting} postponed until after the deployment, with no result so far."
    said_above = {OPEN_CHECKS_REASON}
    if only_a_server := _only_a_server_sentence(car):
        said_above.add(VALUE_ONLY_A_SERVER_SUPPLIES_REASON)
        # Said beside the verdict, because a local plan stage can be met while one of these checks is open.
        stated = f"{stated} {only_a_server}"
    # A verdict never stands alone: the leading reason the evidence has gaps follows it. The open postponed checks
    # and the checks only a server decides were just said.
    causes = [
        cause
        for gap, cause in zip(car.evidence_status.reasons, gap_causes(car.evidence_status), strict=True)
        if gap.reason not in said_above
    ]
    if causes:
        stated = f"{stated} The evidence has gaps: {causes[0]}. {GAPS_LISTED}"
    if not_decided is not None:
        return (
            f"{stated} Integrity: could not be decided, because {not_decided}, so this verdict is only what the record "
            "says."
        )
    if not held:
        return f"{stated} Integrity: verification FAILED, so this verdict is only what the record says."
    if not confirmed:
        return f"{stated} Integrity: the record's files agree, but verification did not confirm the record."
    return f"{stated} Integrity: the record's files agree. It is unsigned, and only its writer vouches for it."


def _stage_uncertain(car: CAR, stage: Stage) -> list[str]:
    entry = car.stages[stage]
    name = stage_name(stage).lower()
    found: list[str] = []
    # The checks only a server decides have a sentence of their own below.
    undecided = undecided_count(entry) - count_of(entry.coverage.gaps, VALUE_ONLY_A_SERVER_SUPPLIES)
    if undecided:
        found.append(f"At the {name} stage, {plural(undecided, 'evaluation', 'evaluations')} could not be decided.")
    in_scope = entry.coverage.subjects_in_scope.value
    unchecked = in_scope - entry.coverage.subjects_evaluated
    if every_required_check_made(entry.coverage) and unchecked > 0:
        open_to_scanners = any(gap.kind == SCANNER_RESULT_NOT_REQUIRED for gap in entry.coverage.gaps)
        why = "no assertion applied to them, or no scanner decided their checks"
        found.append(
            f"At the {name} stage, {unchecked} of the {in_scope} subjects in scope got no result: {why}."
            if open_to_scanners
            else f"At the {name} stage, no assertion applied to {unchecked} of the {in_scope} subjects in scope."
        )
    found.extend(incomplete_reports(entry, name))
    if entry.excluded_assertions:
        listed = ", ".join(each.id for each in entry.excluded_assertions)
        count = len(entry.excluded_assertions)
        found.append(
            f"At the {name} stage, {plural(count, 'assertion was', 'assertions were')} left out because a run of this "
            f"kind of change does not evaluate {'it' if count == 1 else 'them'}: {listed}."
        )
    hidden = len(entry.redaction.redacted)
    # Post-verify also hides what it must of the values after the apply that its settling checks read.
    hidden += 0 if entry.resource_redaction is None else len(entry.resource_redaction.redacted)
    if hidden:
        found.append(f"At the {name} stage, {plural(hidden, 'value was', 'values were')} hidden from the assertions.")
    per_assertion = entry.coverage.subjects_per_assertion
    empty = len(without_a_subject(car, stage))
    if not every_required_check_made(entry.coverage) and empty:
        found.append(
            f"At the {name} stage, {empty} of {plural(len(per_assertion), 'assertion', 'assertions')} applied to no "
            f"subject in scope, so {entry.coverage.subjects_evaluated} of "
            f"{entry.coverage.subjects_in_scope.value} subjects were checked."
        )
    # Once post-verify has run, the checks the plan stage postponed are settled, and their own section says how.
    settled = Stage.POST_VERIFY in car.stages
    found.extend(
        f"At the {name} stage: {gap_sentence(gap)}"
        for gap in entry.coverage.gaps
        if not (settled and gap.kind == CHECKED_AFTER_DEPLOYMENT)
    )
    if entry.coverage.truncated.value:
        found.append(f"At the {name} stage, the evaluation input was cut short.")
    if entry.coverage.sampled:
        found.append(f"At the {name} stage, only a sample of the subjects was checked.")
    return found


def _missing_stages(car: CAR) -> list[str]:
    found: list[str] = []
    out_of_scope = {excluded.stage for excluded in car.out_of_scope}
    recorded = ordered(car)
    for stage in car.expected_stages:
        if stage in car.stages or stage in out_of_scope:
            continue
        later = any(list(Stage).index(other) > list(Stage).index(stage) for other in recorded)
        tail = ", although a later stage is recorded" if later else ""
        # Said after a missing stage, so that what it would have recorded is named.
        follows = {
            Stage.PRE_DEPLOY: f" {NO_APPROVAL_STAGE}",
            Stage.POST_VERIFY: f" {activity_report(car).nothing_read_back}",
        }.get(stage, "")
        found.append(f"The record has no {stage_name(stage).lower()} stage{tail}.{follows}")
    for excluded in car.out_of_scope:
        if excluded.stage is Stage.POST_VERIFY and excluded.reason == "not_supported":
            found.append(activity_report(car).cannot_read_back)
        else:
            reason = words(OUT_OF_SCOPE_REASONS, excluded.reason)
            found.append(f"The {stage_name(excluded.stage).lower()} stage is not in scope: {reason}.")
    in_scope = Stage.PRE_DEPLOY in car.expected_stages and Stage.PRE_DEPLOY not in out_of_scope
    pre_deploy = car.stages.get(Stage.PRE_DEPLOY)
    if in_scope and pre_deploy is not None:
        found.extend(_pre_deploy_uncertain(pre_deploy))
    return found


def _pre_deploy_uncertain(pre_deploy: StageRecord) -> list[str]:
    """What the pre-deploy stage leaves uncertain: the change's approvals, whether its commits were reviewed, and the
    details of the job that applies it."""
    found: list[str] = []
    if isinstance(pre_deploy.approvals, NotReadByTheStage):
        found.append(APPROVALS_NOT_READ)
    elif isinstance(pre_deploy.approvals, NotSuppliedByTheServer):
        found.append(APPROVALS_UNKNOWN)
    elif not pre_deploy.listed_approvals:
        found.append(NO_APPROVAL)
    review = pre_deploy.commit_review
    if isinstance(review, NotReadByTheStage):
        found.append(COMMITS_REVIEWED_NOT_READ)
    elif isinstance(review, NotSuppliedByTheServer):
        found.append(COMMITS_REVIEWED_UNKNOWN)
    elif review is None:
        found.append(NO_COMMIT_REVIEW)
    elif COMMIT_REVIEW_RESULTS[review.outcome][0] in REVIEW_UNCERTAIN:
        found.append(REVIEW_UNCERTAIN[COMMIT_REVIEW_RESULTS[review.outcome][0]])
    if isinstance(pre_deploy.apply_job_details, NotSuppliedByTheServer):
        found.append(APPLY_JOB_UNKNOWN)
    return found


def _memory_not_held(car: CAR) -> bool:
    """Whether the evaluator ran on a platform that could not enforce its memory limit."""
    evaluators = (event.provenance.evaluator for event in car.events_if_listed)
    return any(isinstance(ran, OpaEvaluator) and not ran.limits.memory_limit.enforced for ran in evaluators)


def _uncertain(car: CAR, verified: VerifyReport) -> Section:
    held = verified.problems == () and not verified.not_decided
    verification = verified.verification
    found = [] if held else [UNCERTAIN_AFTER_A_FAILURE]
    if verified.refused_although_held is not None:
        found = [UNCERTAIN_WHEN_NOT_CHECKED if verified.only_unchecked else UNCERTAIN_AFTER_A_FAILURE]
    under: dict[int, tuple[str, ...]] = {}
    if verified.not_decided:
        words = verified.not_given_words
        count = len(verified.files_not_given)
        found = [NOT_DECIDED_UNCERTAIN.format(rest=words.rest)]
        if count:
            found.append(NOT_GIVEN_ITEM.format(files=files_not_given_words(count, starts_sentence=True)))
            under[1] = tuple(str(problem) for problem in verified.files_not_given)
        if words.signature is not None or not count:
            # A key that is not held, or a file the CLI's own check did not name: only the contract's detail names it.
            cause = verified.not_given_cause(starts_sentence=True)
            found.append(NOT_GIVEN_BY_THE_CONTRACT.format(cause=cause, first=verified.integrity_detail))
    after = verification.properties.check_after_deployment
    if after.state == "failed":
        why = property_result_sentence(AFTER_DEPLOYMENT, after.state, after.reason)
        found.append(f"The check after deployment failed. {why}")
    found.extend(_missing_stages(car))
    if car.evidence_status.value == "has_gaps":
        causes = " ".join(sentence(cause) for cause in gap_causes(car.evidence_status))
        found.append(f"The record's evidence has gaps. {causes}")
    for stage in ordered(car):
        found.extend(_stage_uncertain(car, stage))
    found.extend(activity_report(car).uncertain(car))
    if APPLY_JOB_UNKNOWN in found:
        under[found.index(APPLY_JOB_UNKNOWN)] = APPLY_JOB_NOT_SHOWN
    if _memory_not_held(car):
        found.append(MEMORY_NOT_ENFORCED)
    if car.coverage.substituted_inputs:
        found.append(f"{plural(len(car.coverage.substituted_inputs), 'input was', 'inputs were')} substituted.")
    found.append(NO_FRAMEWORK)
    nested = tuple(tuple(map(plain, under.get(number, ()))) for number in range(len(found))) if under else ()
    return Section("What remains uncertain?", (Items(tuple(plain(item) for item in found), nested),))


def _verification_properties(verified: VerifyReport) -> dict[str, str]:
    """What a SARIF file says of how the record was verified."""
    level = verified.verification.trust_level
    found = {"trust_level": level.level, "trust_level_reason": level.reason}
    if verified.verification.signing_keys_file is not None:
        found["signing_keys_file_digest"] = verified.verification.signing_keys_file.digest
    return {name: value for name, value in found.items() if value is not None}


def build_report(record: Record, verified: VerifyReport, *, list_names: bool) -> Report:
    """The report for a record that has been verified. It states the verification result; it never assumes one.

    ``list_names`` says whether the report may list the names of resources, accounts and regions that a section only
    counts otherwise. The report written to a file lists them. A report printed or put in a job summary does not.
    """
    car = record.car
    not_decided = verified.not_decided
    held = verified.problems == () and not not_decided
    if not_decided:
        # A run statement that does not accept the record is said first: it fails the record whatever the files hold.
        said = NOT_DECIDED.format(cause=verified.not_given_cause(), rest=verified.not_given_words.rest)
        notice = [said] if verified.statement_refusal is None else [verified.statement_refusal, said]
    else:
        notice = [] if held else [FAILED.format(problems=plural(len(verified.problems), "problem", "problems"))]
        if verified.refused_although_held is not None:
            notice.append(verified.refused_although_held)
    if notice and verified.revoked_keys is not None:
        notice[0] = f"{notice[0]} {verified.revoked_keys}"
    failed_because = tuple(notice)
    file = verified.verification.signing_keys_file
    signed_by_server = None
    if verified.verification.trust_level.level == "policy_enforced" and file is not None:
        signed_by_server = SIGNED.format(server=file.server)
    notice.extend([INTEGRITY_IS_NOT_AUTHORIZATION, signed_by_server or UNSIGNED])
    title = f"Change Assurance Record: unit {car.unit}"
    postponed = postponed_section(car)
    sections: tuple[Section, ...] = (
        change_section(record),
        checked_section(
            car, listed_event_documents(record), stage_assertions(record), vulnerability_notes(record, verified)
        ),
        *activity_report(car).extra_sections(record, verified.resolutions, list_names=list_names),
        *(() if postponed is None else (postponed,)),
        happened_section(car),
        evidence_section(car, verified),
        _uncertain(car, verified),
    )
    return Report(
        title=plain(f"UNVERIFIED: {title}" if failed_because else title),
        status=_status(
            car,
            held,
            not_decided=verified.not_given_cause(counted=False) if not_decided else None,
            confirmed=not failed_because,
        ),
        notice=tuple(notice),
        sections=sections,
        verified=not failed_because,
        failed_because=failed_because,
        undecided=verified.only_unchecked,
        revoked_keys=verified.revoked_keys,
        sarif_properties=_verification_properties(verified),
    )


def check_out_dir(out: Path, record: Record) -> None:
    """Refuse to write a report inside a record package: it lists every file it holds, and verify would find one more.

    A unit's own directory under iac check's --out is not a record package, and a report may be written there.
    """
    # A record package's car.json read on its own carries no manifest, so the folder is checked for one too.
    in_package = record.manifest is not None or (record.root / MANIFEST_FILE).exists()
    if in_package and out.expanduser().resolve(strict=False).is_relative_to(record.root.resolve(strict=False)):
        raise UsageError(f"--out {out} is inside the record package. Choose a folder outside it.")
