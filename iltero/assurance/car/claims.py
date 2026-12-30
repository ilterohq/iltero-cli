"""What verification can say of a record, one line at a time, and which of the lines it may still say when the record
does not hold."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Protocol

from iltero_schemas.change_types import IAC_RUNTIME_CHECK, IMAGE_DEPLOY
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.report_trust import StatementTrustRoot
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.car.attribution import ci_job
from iltero.assurance.car.commit_review import commit_review_line
from iltero.assurance.car.completeness import authorization, completeness, gap_causes, scope, verdict
from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.car.not_given import NotGivenWords
from iltero.assurance.car.record_evaluations import evaluates_nothing
from iltero.assurance.car.report.display import compliance_sentence, signed_by, trust_level_label
from iltero.assurance.car.report.words import SUBJECTS_COUNTED_FROM, words
from iltero.assurance.car.run_statement_line import statement_line
from iltero.assurance.car.verify import written_by_hand
from iltero.assurance.iac.car.binding import deployment_line, plan_binding
from iltero.assurance.iac.car.drift import drift_line
from iltero.assurance.iac.runtime.reading import runtime_reading_line
from iltero.assurance.image.build.record_checks import build_line, image_line
from iltero.assurance.image.deploy.record_checks import image_deployment_line, image_reading_line
from iltero.assurance.image.scan.record_checks import scan_line, scanned_image_line
from iltero.assurance.run.explain import plural
from iltero.core.exceptions import EvaluatorError


class ClaimFacts(Protocol):
    """What the lines are made from. The report of a verification gives each of these."""

    @property
    def verification(self) -> VerificationReport: ...

    @property
    def problems(self) -> tuple[Problem, ...]: ...

    @property
    def not_decided(self) -> bool: ...

    @property
    def not_given_words(self) -> NotGivenWords: ...

    def not_given_cause(self, *, counted: bool = True, starts_sentence: bool = False) -> str: ...

    def trust_reason_text(self, *, after_dash: bool = False, one_line: bool = False) -> str: ...

    @property
    def statement_not_checked(self) -> str | None: ...

    @property
    def revoked_keys(self) -> str | None: ...


NOT_ESTABLISHED = "NOT ESTABLISHED — record integrity failed"


# What the lines say when something was not given, so the record could not be decided.
NOT_ESTABLISHED_NOT_GIVEN = "NOT ESTABLISHED — {cause}"


NOT_DECIDED_INTEGRITY = "NOT DECIDED — {cause}. {rest}"


NOT_CHECKED_VERDICT = "NOT CHECKED — the record says: {verdict}. {cause}, so this is not verified."


# What a reader is told, in the order it is told: what is being verified and by what authority first,
# then what the record says about itself — which is only worth reading if the record holds together.
CLAIMS: tuple[tuple[str, str], ...] = (
    ("trust_level", "Trust level"),
    ("signed_by", "Signed by"),
    ("run_statement", "Run statement"),
    ("record_integrity", "Record integrity"),
    ("framework_compliance", "Framework compliance"),
    ("evidence_status", "Evidence status"),
    ("completeness", "Completeness"),
    ("verdict", "Verdict"),
    ("scope", "Scope"),
    ("authorization", "Authorization"),
    ("commit_review", "Commit review"),
    ("ci_job", "CI job"),
    ("assertion_results", "Assertion results"),
    ("policy_source", "Policy source"),
    ("plan_binding", "Plan binding"),
    ("deployment", "Deployment"),
    ("drift_check", "Drift check"),
    ("image", "Image"),
    ("build", "Build"),
    ("coverage", "Coverage"),
)


NOT_SIGNED = "HOLDS TOGETHER — file digests only. Anyone who can edit this record can recompute every digest in it"


SIGNED_HOLDS = (
    "HOLDS — a run statement names the digest of this record as it was written. The run statement is signed "
    "with a key of {server}, according to the signing keys file you gave"
)


NO_SIGNER = "NONE — no run statement was given, or its signature did not verify"


SIGNER_NOT_CHECKED = "NONE — the run statement's signature was not checked"


# The contract's sentence every report shows, after the state verify gives framework compliance.
FRAMEWORK_COMPLIANCE_LINE = f"NOT ASSESSED — {compliance_sentence(after_dash=True, one_line=True)}"


NOT_RE_RUN = "NOT RE-RUN BY VERIFY — verification reads the recorded results. `iltero record replay` runs them again"


# Whether every rule in the record can be derived again from the rule it came from.
ALL_COMPILED = "COMPILED — every program was compiled from its assertion, and can be compiled again"


CUSTOM_POLICY = (
    "CUSTOM POLICY — {programs} written by hand. A replay runs the code the record keeps. "
    "Hand-written programs cannot be compiled again"
)


# What the coverage line says when the record carries no check at all.
NO_ASSERTIONS = "NO ASSERTIONS — this record evaluated nothing"


# Who fixed the list of assertions a stage required, by the record's code for it.
_ASSERTIONS_FROM: Final = {
    "server_pinned": "fixed by the server, as the record states",
    "project_files": "from the project's files",
}

# These lines hold for every record, whatever it says about itself.
_UNCONDITIONAL: Final = frozenset(
    {"trust_level", "signed_by", "run_statement", "record_integrity", "framework_compliance"}
)


@dataclass(frozen=True)
class Claim:
    """One thing the report says, under a stable name and a label for a reader."""

    key: str
    label: str
    value: str


def _signed_by(root: StatementTrustRoot | None, signing_keys_file: SigningKeysFile | None, revoked: str | None) -> str:
    if root is None:
        return NO_SIGNER if revoked is None else f"{NO_SIGNER}. {revoked}"
    if signing_keys_file is None:
        raise EvaluatorError("a key signed the run statement, and no signing keys file was read")
    return signed_by(root.key_id, signing_keys_file, one_line=True)


def _policy_source(car: CAR) -> str:
    """Whether every rule here can be derived again, or some of it is code somebody wrote.

    A compiled rule is re-derived from the assertion it came from, and refused
    if it differs. Hand-written policy cannot be: what runs again is the code
    the record kept. A reader weighing a record has to be told which it holds.
    """
    written = written_by_hand(car)
    return (
        ALL_COMPILED
        if not written
        else CUSTOM_POLICY.format(programs=plural(len(written), "program was", "programs were"))
    )


def _coverage(car: CAR) -> str:
    """One line per stage: how many assertions it expected, over how many subjects, and how each was counted."""
    return "; ".join(
        f"{stage.value}: {plural(record.coverage.assertions_required.value, 'assertion', 'assertions')} "
        f"{words(_ASSERTIONS_FROM, record.coverage.assertions_required.origin)}, over "
        f"{plural(record.coverage.subjects_in_scope.value, 'subject', 'subjects')} "
        f"({words(SUBJECTS_COUNTED_FROM, record.coverage.subjects_in_scope.counted_from)})"
        for stage, record in sorted(car.stages.items(), key=lambda item: list(Stage).index(item[0]))
    )


# The deployment and drift-check lines of an activity that does not describe its deployment as an IaC change does.
_DEPLOYMENT_LINES: Final[dict[str, Callable[[CAR], str]]] = {IMAGE_DEPLOY.name: image_deployment_line}


# These two give every reading line the same arguments. Only a runtime check's line reads the verification facts.
def _image_reading_line(car: CAR, verification: VerificationReport) -> str:
    return image_reading_line(car)


def _iac_drift_line(car: CAR, verification: VerificationReport) -> str:
    return drift_line(car)


_READING_LINES: Final[dict[str, Callable[[CAR, VerificationReport], str]]] = {
    IMAGE_DEPLOY.name: _image_reading_line,
    IAC_RUNTIME_CHECK.name: runtime_reading_line,
}


def claims_of(record: Record, facts: ClaimFacts, signing_keys_file: SigningKeysFile | None) -> tuple[Claim, ...]:
    """What can be claimed. When anything does not hold, nothing the record says about itself is claimed. When the
    contract could not decide the record because a signing key or a file was not given, the record's own verdict is
    shown marked as not checked, and every other line the record says of itself is not established."""
    car = record.car
    verification, problems, not_decided = facts.verification, facts.problems, facts.not_decided
    level = verification.trust_level
    if not_decided:
        integrity = NOT_DECIDED_INTEGRITY.format(cause=facts.not_given_cause(), rest=facts.not_given_words.rest)
    elif problems:
        integrity = f"FAILED — {plural(len(problems), 'problem', 'problems')}. Nothing the record says is established"
    elif level.level == "policy_enforced":
        if signing_keys_file is None:
            raise EvaluatorError("a run statement holds, and no signing keys file was read")
        integrity = SIGNED_HOLDS.format(server=signing_keys_file.server)
    else:
        integrity = NOT_SIGNED
    values = {
        "trust_level": f"{trust_level_label(level.level)} — {facts.trust_reason_text(after_dash=True, one_line=True)}",
        "signed_by": SIGNER_NOT_CHECKED
        if facts.statement_not_checked is not None
        else _signed_by(verification.trust_root, signing_keys_file, facts.revoked_keys),
        "run_statement": statement_line(verification, facts.statement_not_checked),
        "record_integrity": integrity,
        "framework_compliance": FRAMEWORK_COMPLIANCE_LINE,
        "evidence_status": (
            "HAS GAPS — "
            + "; ".join(
                f"{cause} ({gap.reason})"
                for cause, gap in zip(gap_causes(car.evidence_status), car.evidence_status.reasons, strict=True)
            )
            if car.evidence_status.value == "has_gaps"
            else "WHOLE — every required check was run and nothing is missing from the evidence"
        ),
        "completeness": completeness(car),
        "verdict": verdict(car),
        "scope": scope(car),
        "authorization": authorization(car),
        "commit_review": commit_review_line(car),
        "ci_job": ci_job(car),
        "assertion_results": NOT_RE_RUN,
        "policy_source": _policy_source(car),
        "plan_binding": plan_binding(car),
        "deployment": _DEPLOYMENT_LINES.get(car.change.activity, deployment_line)(car),
        "drift_check": _READING_LINES.get(car.change.activity, _iac_drift_line)(car, verification),
        "image": scanned_image_line(car) or image_line(car),
        "build": scan_line(car) or build_line(record),
        "coverage": NO_ASSERTIONS if evaluates_nothing(car) else _coverage(car),
    }
    if not_decided:
        values["verdict"] = NOT_CHECKED_VERDICT.format(
            verdict=values["verdict"], cause=facts.not_given_cause(counted=False, starts_sentence=True)
        )
        unestablished = NOT_ESTABLISHED_NOT_GIVEN.format(cause=facts.not_given_cause(counted=False))
        return tuple(
            Claim(key, label, values[key] if key in _UNCONDITIONAL | {"verdict"} else unestablished)
            for key, label in CLAIMS
        )
    return tuple(
        Claim(key, label, values[key] if not problems or key in _UNCONDITIONAL else NOT_ESTABLISHED)
        for key, label in CLAIMS
    )
