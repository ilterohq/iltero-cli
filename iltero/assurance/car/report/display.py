"""The contract's display words, as the CLI shows them: the one place the CLI reads ``iltero_schemas.display``.

The contract words every code it defines (a result status, a verdict, a trust level, a status reason) so the CLI and
the server say the same thing. Each lookup here returns the contract's words for one code. A sentence with
placeholders is filled by the contract's ``render``: every value is text the caller has already checked, so a value
``render`` refuses is a fault of this build, never shown half-filled.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from typing import assert_never

from iltero_schemas.display import DISPLAY_WORDS, CodeMarkup, Text, render, render_with_code_values
from iltero_schemas.display.words import result_sentence
from iltero_schemas.models.common.kept_file_storage import KeptFileStorageProblem, KeptFileStorageState
from iltero_schemas.models.common.verification_states import VerificationState
from iltero_schemas.models.image.served_databases import ROLE_WORDS, SCANNER_WORDS
from iltero_schemas.models.image.vulnerability_exception_coverage import NotAllFindingsListedReason
from iltero_schemas.trust import SigningKeysFile

from iltero.core.exceptions import EvaluatorError


def filled(entry: Text, values: Mapping[str, str]) -> str:
    try:
        return render(entry, values)
    except ValueError as exc:
        raise EvaluatorError(f"a sentence could not be worded: {exc}") from None


def in_sentence(text: str) -> str:
    """Words that start with a capital, as they read after a dash or inside another sentence."""
    return text[:1].lower() + text[1:]


def _shaped(text: str, *, lower: bool, one_line: bool) -> str:
    """A contract sentence lower-cased to follow a dash, and without its final full stop on a one-line claim."""
    if one_line and text.endswith("."):
        text = text[:-1]
    return in_sentence(text) if lower else text


def status_word(status: str, *, in_sentence: bool = False) -> str:
    """The word for a result status, as a label ("Not met") or inside a sentence ("not met")."""
    word = DISPLAY_WORDS.result_statuses[status].word
    return _shaped(word, lower=in_sentence, one_line=False)


def verdict_word(value: str, *, in_sentence: bool = False) -> str:
    """The word for a verdict, as a label ("Checks met") or inside a sentence ("checks met")."""
    word = DISPLAY_WORDS.verdicts[value].word
    return _shaped(word, lower=in_sentence, one_line=False)


def verdict_sentence(value: str, reason: str | None, *, in_sentence: bool = False) -> str:
    """What a verdict says a stage found: its reason's sentence when the contract words one, else the verdict's."""
    verdict = DISPLAY_WORDS.verdicts[value]
    entry = verdict.reasons.get(reason) if reason is not None else None
    return _shaped(filled(entry if entry is not None else verdict.sentence, {}), lower=in_sentence, one_line=False)


def verdict_reason(value: str, reason: str) -> str:
    """Why a verdict is what it is, in words, as it reads in brackets after the verdict on one line."""
    return _shaped(filled(DISPLAY_WORDS.verdicts[value].reasons[reason], {}), lower=True, one_line=True)


def property_result_sentence(name: str, state: VerificationState, reason: str | None) -> str:
    """The sentence that says what the verification property ``name`` found, for the result ``state`` and ``reason``."""
    try:
        entry = result_sentence(DISPLAY_WORDS, name, state, reason)
    except ValueError as exc:
        raise EvaluatorError(f"a sentence could not be worded: {exc}") from None
    return filled(entry, {})


def trust_level_label(level: str) -> str:
    """The trust level as a reader reads it ("Self-attested")."""
    return DISPLAY_WORDS.trust_levels[level].label


def trust_reason(level: str, reason: str, *, after_dash: bool = False, one_line: bool = False) -> str:
    """Why the verifier gave the record its trust level: a sentence, lower-cased after a dash, without its stop on
    one line."""
    text = filled(DISPLAY_WORDS.trust_levels[level].reasons[reason], {})
    return _shaped(text, lower=after_dash, one_line=one_line)


def compliance_sentence(*, after_dash: bool = False, one_line: bool = False) -> str:
    """The sentence every report shows: a record never establishes compliance with a framework."""
    return _shaped(filled(DISPLAY_WORDS.always_shown.compliance, {}), lower=after_dash, one_line=one_line)


def _signer_values(key_id: str, file: SigningKeysFile) -> dict[str, str]:
    """The placeholders of every sentence that says who signed a document."""
    return {
        "key_id": key_id,
        "server": file.server,
        "operator": file.operator,
        "issued_at": file.issued_at,
        "given_signing_keys_file_digest": file.file_digest,
    }


def signed_by(key_id: str, file: SigningKeysFile, *, one_line: bool = False) -> str:
    """Who signed the run statement: a key the signing keys file ``file`` lists."""
    text = filled(DISPLAY_WORDS.signed_by, _signer_values(key_id, file))
    return _shaped(text, lower=False, one_line=one_line)


def reissued_run_statement(
    reason: str, replaced_digest: str, replaced_key_id: str, reissued_at: str, *, one_line: bool = False
) -> str:
    """Why the server re-issued a run statement that verified and replaces another, and what that means for a reader."""
    values = {"replaced_digest": replaced_digest, "replaced_key_id": replaced_key_id, "reissued_at": reissued_at}
    return _shaped(filled(DISPLAY_WORDS.reissued_run_statement[reason], values), lower=False, one_line=one_line)


def scanner_results_counted_sentence(value: str, *, one_line: bool = False) -> str:
    """What the run statement says of the counting of an accepted record's scanner results. The sentence reports the
    statement's word, not something the CLI checked."""
    return _shaped(filled(DISPLAY_WORDS.scanner_results_counted[value], {}), lower=False, one_line=one_line)


def refused_record_sentence(reason: str) -> str | None:
    """Why the server refused a record, for a reason the contract names, and ``None`` for a reason of the server's own,
    which is shown by its code."""
    words = DISPLAY_WORDS.refused_record_reasons.get(reason)
    return None if words is None else filled(words, {})


@cache
def _reason_sentences() -> dict[str, Text]:
    """Every status reason's sentence, by its code. A code means one thing, whatever status it explains."""
    found: dict[str, Text] = {}
    for reasons in DISPLAY_WORDS.status_reasons.values():
        for code, words in reasons.items():
            if code in found and found[code] != words.sentence:
                raise EvaluatorError(f"the contract words reason {code} twice")
            found[code] = words.sentence
    return found


def reason_sentence(code: str) -> str | None:
    """The sentence for a reason a check ended as it did, or ``None`` for a code the contract does not word."""
    entry = _reason_sentences().get(code)
    return None if entry is None else filled(entry, {})


def platform_words(platform: str | None) -> str:
    """The platform an image index names for a platform image, or the contract's words when it names none."""
    return platform or DISPLAY_WORDS.placeholder_words.platform_not_named


def version_words(version: str) -> str:
    """The installed version of a package, or the contract's words when the scanner stated none."""
    return version or DISPLAY_WORDS.placeholder_words.version_not_stated


def scanner_words(tool: str) -> str:
    """The scanner's name as the contract writes it."""
    return SCANNER_WORDS[tool]


def database_words(tool: str, role: str) -> str:
    """A vulnerability database named by its scanner and its role ("Trivy Java database")."""
    return f"{SCANNER_WORDS[tool]} {ROLE_WORDS[role]}"


def database_age_note(*, database: str, age_days: str) -> str:
    """How old the oldest vulnerability database the scans matched against was at the check."""
    return filled(DISPLAY_WORDS.notes.vulnerability_database_age.age, {"database": database, "age_days": age_days})


def age_limit_note(source: str, values: Mapping[str, str]) -> str:
    """The age limit of the vulnerability databases, and where it came from, by the source's key."""
    return filled(DISPLAY_WORDS.notes.vulnerability_database_age.limit[source], values)


def database_mirror_note(*, database: str, registry: str, published_at: str) -> str:
    """A database the server served from a mirror the organization declared."""
    values = {"database": database, "registry": registry, "published_at": published_at}
    return filled(DISPLAY_WORDS.notes.vulnerability_database_age.downloaded_from_a_mirror, values)


def another_image_note(*, scanner: str, platform: str, scanned_digest: str, platform_digest: str) -> str:
    """A scan whose report or package list names another platform image than the one it was given for."""
    values = {
        "scanner": scanner,
        "platform": platform,
        "scanned_digest": scanned_digest,
        "platform_digest": platform_digest,
    }
    return filled(DISPLAY_WORDS.notes.scan_names_another_image.manifest, values)


def another_configuration_note(
    *, scanner: str, platform: str, scanned_configuration_digest: str, platform_configuration_digest: str
) -> str:
    """A Trivy scan whose report names another image configuration than its platform image's."""
    values = {
        "scanner": scanner,
        "platform": platform,
        "scanned_configuration_digest": scanned_configuration_digest,
        "platform_configuration_digest": platform_configuration_digest,
    }
    return filled(DISPLAY_WORDS.notes.scan_names_another_image.configuration, values)


def scanner_settings_not_checked_note(*, scanner: str, platform: str) -> str:
    """A report of a scanner the pipeline ran, which does not show the settings it ran with."""
    return filled(DISPLAY_WORDS.notes.scanner_settings_not_checked, {"scanner": scanner, "platform": platform})


def gap_from_the_build_note() -> str:
    """Said at a deployment beside a vulnerability gap that comes from the build's scans."""
    return filled(DISPLAY_WORDS.notes.vulnerability_gap_from_the_build, {})


def external_image_not_scanned_note() -> str:
    """Said first at a deployment of an image accepted by its digest whose acceptance names no scan run."""
    return filled(DISPLAY_WORDS.notes.external_image_not_scanned, {})


def external_image_scanned_note() -> str:
    """Said first at a deployment of an image accepted by its digest whose acceptance names a scan run."""
    return filled(DISPLAY_WORDS.notes.external_image_scanned, {})


def external_image_scan_run_note(values: Mapping[str, str]) -> str:
    """Says which scan run an accepted external image's vulnerability checks read, and how many the server counted."""
    return filled(DISPLAY_WORDS.notes.external_image_scan.scan_run, values)


@dataclass(frozen=True)
class NoteLine:
    """A sentence beside a check's result, kept with its values so each report format can delimit them as it needs.

    A value is shown as code in Markdown and HTML, so it never reads as the sentence's own words. In plain text it is
    shown as it is.
    """

    entry: Text
    values: Mapping[str, str]

    def text(self) -> str:
        """The sentence with its values as they are."""
        return filled(self.entry, self.values)

    def with_values_as_code(self, markup: CodeMarkup) -> str:
        """The sentence with each value as code in ``markup``, and the sentence's own text escaped for HTML."""
        try:
            return render_with_code_values(self.entry, self.values, markup)
        except ValueError as exc:
            raise EvaluatorError(f"a sentence could not be worded: {exc}") from None


def _line(entry: Text, values: Mapping[str, str]) -> NoteLine:
    """``entry`` with ``values``, refused here when the contract cannot word it."""
    line = NoteLine(entry, dict(values))
    line.text()
    return line


def finding_not_excepted_line(values: Mapping[str, str]) -> NoteLine:
    """A finding a failed check fails on that no served exception covers."""
    return _line(DISPLAY_WORDS.notes.vulnerability_finding_not_excepted, values)


def finding_excepted_line(values: Mapping[str, str]) -> NoteLine:
    """A finding a failed check fails on that a served exception in force covers."""
    return _line(DISPLAY_WORDS.notes.vulnerability_finding_excepted, values)


def no_exception_in_force_line(reason: str, values: Mapping[str, str]) -> NoteLine:
    """Why an exception about a finding did not cover it, by the reason's key."""
    return _line(DISPLAY_WORDS.notes.no_exception_in_force[reason], values)


def findings_not_all_listed_line(reason: NotAllFindingsListedReason) -> NoteLine:
    """Why the finding lines of a failed check do not explain its result alone, by the reason's key."""
    return _line(dict(DISPLAY_WORDS.notes.vulnerability_findings_not_all_listed)[reason], {})


def kept_file_storage_not_attested_note(
    state: KeptFileStorageState, problem: KeptFileStorageProblem | None
) -> str | None:
    """Why nothing shows that a run's kept files were kept where they cannot be deleted before the retention period
    ends, or ``None`` when the run's storage was attested. ``problem`` is the one the run statement names for a storage
    that was not attested. A state without its problem cannot occur, so it raises."""
    words = DISPLAY_WORDS.notes.kept_file_storage_not_attested
    if state == "attested":
        return None
    if state == "no_storage":
        return filled(words.no_storage, {})
    if state == "not_attested":
        if problem is None:
            raise EvaluatorError("a run's kept file storage that is not attested names no problem")
        return filled(words.not_attested[problem], {})
    assert_never(state)


def audit_package_checks() -> str:
    """What verifying an audit package checks, in the contract's words."""
    return filled(DISPLAY_WORDS.audit_package.checks, {})


def audit_package_does_not_show() -> list[str]:
    """What verifying an audit package does not show, one sentence each, in the contract's order."""
    return [filled(entry, {}) for entry in DISPLAY_WORDS.audit_package.does_not_show]


def record_with_its_cited_files() -> str:
    """Said of a record whose cited files are all in the audit package and are the files it names."""
    return filled(DISPLAY_WORDS.audit_package.record_with_its_cited_files, {})


def record_without_its_cited_files(*, unit: str, files: str, record_verify_command: str) -> str:
    """Said of a record whose cited files the audit package does not hold, with the command that finishes the check."""
    values = {"unit": unit, "files": files, "record_verify_command": record_verify_command}
    return filled(DISPLAY_WORDS.audit_package.record_without_its_cited_files, values)


def record_that_differs_without_its_cited_files(*, unit: str, files: str, record_verify_command: str) -> str:
    """Said after the differences of a record that differs from its run statement and whose cited files the audit
    package does not hold, with the command that finishes the check."""
    values = {"unit": unit, "files": files, "record_verify_command": record_verify_command}
    return filled(DISPLAY_WORDS.audit_package.record_that_differs_without_its_cited_files, values)


def given_files_not_used_count(count: int) -> str:
    """Said of files given beside an audit package that nothing in it uses, with how many there are."""
    return filled(DISPLAY_WORDS.audit_package.given_files_not_used_count, {"count": str(count)})


def audit_package_signed_by(key_id: str, file: SigningKeysFile) -> str:
    """Who signed the audit package: a key the signing keys file ``file`` lists."""
    return filled(DISPLAY_WORDS.audit_package.signed_by, _signer_values(key_id, file))


def replaced_audit_package(reason: str, replaced_digest: str, replaced_key_id: str) -> str:
    """What the server states about the audit package this one replaces, and what the verifier did not check."""
    values = {"replaced_digest": replaced_digest, "replaced_key_id": replaced_key_id}
    return filled(DISPLAY_WORDS.audit_package.replaced_package[reason], values)


def no_run_in_audit_package() -> str:
    """Said of an audit package that holds no run."""
    return filled(DISPLAY_WORDS.audit_package.no_run, {})


def server_file_sentence() -> str:
    """Said after each file the server added to an audit package."""
    return filled(DISPLAY_WORDS.audit_package.server_file, {})


def run_list_checks() -> str:
    """What verifying run lists checks, in the contract's words."""
    return filled(DISPLAY_WORDS.run_list.checks, {})


def run_list_does_not_show() -> list[str]:
    """What a run list does not show, one sentence each, in the contract's order."""
    return [filled(entry, {}) for entry in DISPLAY_WORDS.run_list.does_not_show]


def run_list_signed_by(key_id: str, file: SigningKeysFile) -> str:
    """Who signed the run list: a key the signing keys file ``file`` lists."""
    return filled(DISPLAY_WORDS.run_list.signed_by, _signer_values(key_id, file))


def replaced_run_list(reason: str, replaced_digest: str, replaced_key_id: str) -> str:
    """What the server states about the run list this one replaces, and what the verifier did not check."""
    values = {"replaced_digest": replaced_digest, "replaced_key_id": replaced_key_id}
    return filled(DISPLAY_WORDS.run_list.replaced_run_list[reason], values)


def first_run_list() -> str:
    """Said of a run list that names no previous one."""
    return filled(DISPLAY_WORDS.run_list.first_run_list, {})


def no_statement_reason(reason: str) -> str:
    """Why a run that ended has no run statement in a run list."""
    return filled(DISPLAY_WORDS.run_list.no_statement_reasons[reason], {})


def too_many_runs_to_list(run_count: int) -> str:
    """Said of a run list that names no runs because the month had too many."""
    return filled(DISPLAY_WORDS.run_list.too_many_runs_to_list, {"run_count": str(run_count)})


def population_checked(months: str) -> str:
    """Said of the months whose run list an audit package's runs were compared with, both ways."""
    return filled(DISPLAY_WORDS.audit_package.population_checked, {"months": months})


def population_not_checked(reason: str, month: str, issued_at: str) -> str:
    """Said of a month of an audit package's period that was not compared with a run list, by why. ``issued_at`` is the
    time the package says it was issued, which one reason names."""
    entry = DISPLAY_WORDS.audit_package.population_not_checked[reason]
    values = {"month": month, "issued_at": issued_at} if "issued_at" in entry.placeholders else {"month": month}
    return filled(entry, values)


def run_without_a_statement(run_id: str, ended_at: str, reason: str) -> str:
    """Said of a run a run list lists as ended in the package's period with no run statement."""
    values = {"run_id": run_id, "ended_at": ended_at, "reason": no_statement_reason(reason)}
    return filled(DISPLAY_WORDS.audit_package.run_without_a_statement, values)


def runs_open_after_the_period(count: int, month: str) -> str:
    """How many runs of the package's last month were still open when its period ended, or ended after it."""
    return filled(DISPLAY_WORDS.audit_package.runs_open_after_the_period, {"count": str(count), "month": month})
