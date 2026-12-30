"""The fourth question of a report: does the evidence match?

It answers yes or no first, from verification. Then it says what that answer
covers: no signature is checked, the checks are not run again, and whether
every rule can be compiled again. It says last whether what the pipeline
carried out is what was checked, for an activity that carries anything out.
A record that fails verification establishes none of what it says about
itself, so the lines read from it say so instead.
"""

from __future__ import annotations

from iltero_schemas.models.common.car import CAR

from iltero.assurance.car.report.activities.registry import activity_report
from iltero.assurance.car.report.display import trust_level_label
from iltero.assurance.car.report.model import Block, Facts, Items, Paragraph, Section
from iltero.assurance.car.report.text import plain
from iltero.assurance.car.signer import signing_keys_file_words
from iltero.assurance.car.verified import VerifyReport
from iltero.assurance.car.verify import written_by_hand
from iltero.assurance.run.explain import plural, stage_word

MATCHES = (
    "Yes. The record agrees with itself, which is all an unsigned record can show. Every file the record cites is "
    "here, with the digest and size the record gives it. The assertions and compiled programs "
    "it keeps are the ones it names. "
    "Its counts and verdict follow from its results."
)
DOES_NOT_MATCH = "No. Verification found {problems}:"
# What the section says when the record could not be checked because something was not given.
NOT_DECIDED_MATCH = "Not decided. {cause}. {rest} These files are not given:"
NOT_DECIDED_BY_THE_CONTRACT = "Not decided. {cause}. {rest} {first}"
# What the section says when the record holds together and a run statement that holds lists it.
MATCHES_SIGNED = (
    "Yes. The record agrees with itself. A run statement lists this record. The run statement is signed with a key of "
    "{server}, according to the signing keys file you gave. Every file the record cites is here, with the digest and "
    "size the record gives it."
)
NOT_RUN_AGAIN = (
    "No. Verification reads the results the record holds. `iltero record replay` runs the evaluations again "
    "and compares the results."
)
ALL_COMPILED = (
    "The record says each program was compiled from its assertion. Verification did not compile them again. "
    "Each one can be compiled again and compared."
)
BY_HAND = (
    "{programs} by hand. Hand-written programs cannot be compiled again. Only the code the record keeps shows what "
    "they did."
)
NOT_ESTABLISHED = "Not established, because verification failed."
NOT_ESTABLISHED_NOT_GIVEN = "Not established, because {cause}."
# What the report says of the signing keys files the stages name.
STAGE_FILES_LABEL = "Signing keys file each stage says it used"
NO_STAGE_FILES = "None. No stage ran a bundle served by a server."
STAGE_FILES = "{stages}. This is what the record states."
NO_FILE_TO_COMPARE = "No signing keys file was given to compare with."
EVERY_STAGE_NAMES_THE_FILE_GIVEN = "Each is the file given to this check."
STAGES_NAMING_ANOTHER_FILE = "These stages name a different file: {stages}. This is not a failure."


def _stage_files(car: CAR, verified: VerifyReport) -> str:
    """The digest of the signing keys file each stage says it checked its server's bundle against, and which stages
    name another file than the one given."""
    named = [
        (stage_word(stage.value), entry.execution.bundle.signing_keys_file_digest)
        for stage, entry in car.stages.items()
        if entry.execution.bundle is not None and entry.execution.bundle.signing_keys_file_digest is not None
    ]
    if not named:
        return NO_STAGE_FILES
    stated = STAGE_FILES.format(stages="; ".join(f"{stage} {digest}" for stage, digest in named))
    file = verified.verification.signing_keys_file
    if file is None:
        return f"{stated} {NO_FILE_TO_COMPARE}"
    others = [stage for stage, digest in named if digest != file.digest]
    if not others:
        return f"{stated} {EVERY_STAGE_NAMES_THE_FILE_GIVEN}"
    return f"{stated} {STAGES_NAMING_ANOTHER_FILE.format(stages=', '.join(others))}"


def _rules(car: CAR) -> str:
    written = written_by_hand(car)
    return (
        BY_HAND.format(programs=plural(len(written), "program was written", "programs were written"))
        if written
        else ALL_COMPILED
    )


def _trust_level(verified: VerifyReport) -> str:
    """The trust level the verifier gave the record, and why, in words."""
    level = verified.verification.trust_level
    return f"{trust_level_label(level.level)} — {verified.trust_reason_text(after_dash=True)}"


def evidence_section(car: CAR, verified: VerifyReport) -> Section:
    held = not verified.problems and not verified.not_decided
    blocks: list[Block] = []
    if verified.not_decided:
        words = verified.not_given_words
        cause = verified.not_given_cause(starts_sentence=True)
        if verified.files_not_given:
            blocks.append(Paragraph(NOT_DECIDED_MATCH.format(cause=cause, rest=words.rest)))
            blocks.append(Items(tuple(plain(str(problem)) for problem in verified.files_not_given)))
            if words.signature is not None:
                blocks.append(Paragraph(verified.integrity_detail))
        else:
            # The CLI's own check found no file missing, so only the contract's detail names what was not given.
            first = verified.integrity_detail
            blocks.append(Paragraph(NOT_DECIDED_BY_THE_CONTRACT.format(cause=cause, rest=words.rest, first=first)))
    elif verified.refused_although_held is not None:
        answer = "Not decided." if verified.only_unchecked else "No."
        blocks.append(Paragraph(f"{answer} {verified.refused_although_held}"))
    elif held:
        file = verified.verification.signing_keys_file
        if verified.verification.trust_level.level == "policy_enforced" and file is not None:
            blocks.append(Paragraph(MATCHES_SIGNED.format(server=file.server)))
        else:
            blocks.append(Paragraph(MATCHES))
    else:
        blocks.append(Paragraph(DOES_NOT_MATCH.format(problems=plural(len(verified.problems), "problem", "problems"))))
        blocks.append(Items(tuple(plain(problem) for problem in verified.problems)))
        # The contract's detail of a failed integrity result, which says that a revoked key signed a bundle.
        if verified.integrity_detail:
            blocks.append(Paragraph(verified.integrity_detail))
    claimed = {claim.key: claim.value for claim in verified.claims}
    unestablished = (
        NOT_ESTABLISHED_NOT_GIVEN.format(cause=verified.not_given_cause(counted=False))
        if verified.not_decided
        else NOT_ESTABLISHED
    )
    # A report that names no signer says which signing keys file it was given.
    keys_file = (
        (("Signing keys file", signing_keys_file_words(verified.verification.signing_keys_file)),)
        if verified.verification.trust_root is None
        else ()
    )
    rows: tuple[tuple[str, str], ...] = (
        ("Signature", claimed["signed_by"]),
        *keys_file,
        ("Run statement", claimed["run_statement"]),
        ("Trust level", _trust_level(verified) if held or verified.not_decided else NOT_ESTABLISHED),
        (STAGE_FILES_LABEL, _stage_files(car, verified)),
        ("Checks run again", NOT_RUN_AGAIN),
        ("Rules", _rules(car) if held else unestablished),
        ("Verified at", verified.verification.metadata.verified_at),
    )
    match = activity_report(car).match_row(car)
    if match is not None:
        rows = (*rows, (match[0], match[1] if held else unestablished))
    blocks.append(Facts(rows))
    notes = (*verified.notes, *verified.signing_keys_notes)
    if notes:
        blocks.append(Items(tuple(plain(note) for note in notes)))
    return Section("Does the evidence match?", tuple(blocks))
