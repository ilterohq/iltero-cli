"""A plan stage keeps each scanner report redacted, and reads its results from the kept copy."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.redaction import is_redaction_marker, redacted_value_counts
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.stage_scanners import ScannerReport
from iltero_schemas.scanners import SCANNER_PIN, SCANNER_PIN_DIGEST, iac_scanner_configuration_digest
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.context.builder import PlanEnvelope, RedactedContext, plan_contexts
from iltero.assurance.evaluation.compile import CompiledAssertion, CompiledSet, compile_all
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.iac.run.kept_scans import Redaction, scan_report_block, scanner_pin_digest_of
from iltero.assurance.iac.run.pinned_scans import CliScan
from iltero.assurance.iac.run.plan_scanners import ScannerEvidence, keep_scans, refuse_another_plan
from iltero.assurance.iac.run.scanner_check_mappings import keep_scanner_check_mappings, project_scanner_check_mapping
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.stage import StageFiles
from iltero.assurance.scanners.pinned import InstalledScanner
from iltero.config.schema import RedactionConfig
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError
from tests.conftest import FIXTURES, PROJECT_FILE_SOURCES, TERRAFORM, TERRAFORM_FIXTURES
from tests.plan_digests import served_digests
from tests.unit.assurance.evaluation.test_runner import compiled, envelope, run

__all__ = ["compiled", "envelope", "run"]

SCANNERS = FIXTURES / "iac" / "scanners"
PLAN = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
KEPT_PLAN = TERRAFORM.scanner_plan("sha256:" + "2" * 64, PLAN)
# A real Trivy report over the plan fixture, from the contract's scanner evidence vectors.
PLAN_TRIVY_REPORT = Path(str(VECTORS)) / "scanner_evidence" / "iac" / "local_run_scanned_project" / "trivy_report.json"
# The default policy, and no value the plan marks sensitive.
NO_SECRETS = Redaction(policy_from_config(None), (), TOOL_RUN_DIGESTS)


def _files(tmp_path: Path) -> StageFiles:
    return StageFiles(OutLayout(tmp_path, "root"), Stage.PLAN, "2026-09-23T10:00:00.000Z")


def test_each_report_is_kept_and_its_results_are_read_from_the_kept_copy(tmp_path: Path) -> None:
    files = _files(tmp_path)
    scans = (("checkov", SCANNERS / "checkov-terraform-plan.json"), ("trivy", SCANNERS / "trivy-config.json"))
    (checkov, trivy) = keep_scans(files, scans, (), KEPT_PLAN, NO_SECRETS)
    report, observations = checkov.entries
    kept = tmp_path / report.path
    assert report.digest == digest(kept.read_bytes()) == checkov.observations.report_digest
    assert checkov.observations.kept_plan_digest == KEPT_PLAN.digest and checkov.observations.results
    assert observations.ref_id == "checkov-observations.json"
    assert checkov.observations_path == "units/root/plan/checkov-observations.json"
    written = (tmp_path / checkov.observations_path).read_bytes()
    assert written == canonical_bytes(checkov.observations.model_dump(mode="json", by_alias=True))
    assert ScannerObservations.model_validate(json.loads(written)) == checkov.observations
    assert trivy.observations.tool == "trivy" and trivy.observations_path.endswith("/plan/trivy-observations.json")


def test_trivy_s_quoted_configuration_is_not_in_the_kept_report(tmp_path: Path) -> None:
    (trivy,) = keep_scans(_files(tmp_path), (("trivy", SCANNERS / "trivy-config.json"),), (), KEPT_PLAN, NO_SECRETS)
    kept = json.loads((tmp_path / trivy.entries[0].path).read_bytes())
    findings = [finding for result in kept["Results"] for finding in result.get("Misconfigurations") or []]
    assert findings and not any("Code" in finding.get("CauseMetadata", {}) for finding in findings)


def test_a_report_the_contract_cannot_read_is_an_input_error_naming_the_file(tmp_path: Path) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps({"results": "not a report"}), encoding="utf-8")
    with pytest.raises(InvalidInputError, match="broken.json: The checkov report cannot be read"):
        keep_scans(_files(tmp_path), (("checkov", broken),), (), KEPT_PLAN, NO_SECRETS)


def test_a_value_the_plan_marks_sensitive_in_a_kept_field_is_kept_as_a_redaction_marker(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Redaction hides the value where the report holds it, and the kept report still reads."""
    reading = TERRAFORM.read_plan(TERRAFORM_FIXTURES / "plan-create.json")
    secret = reading.sensitive_values[0]
    document = json.loads((SCANNERS / "checkov-terraform-plan.json").read_bytes())
    framework = document if isinstance(document, dict) else document[0]
    framework["results"]["failed_checks"][0]["check_name"] = f"Ensure the password is not {secret}"
    report = tmp_path / "checkov.json"
    report.write_text(json.dumps(document), encoding="utf-8")
    redaction = Redaction(policy_from_config(None), reading.sensitive_values, TOOL_RUN_DIGESTS)
    (kept,) = keep_scans(_files(tmp_path), (("checkov", report),), (), KEPT_PLAN, redaction)
    raw = (tmp_path / kept.report.path).read_bytes()
    kept_document = json.loads(raw)
    kept_framework = kept_document if isinstance(kept_document, dict) else kept_document[0]
    assert secret.encode() not in raw
    assert is_redaction_marker(kept_framework["results"]["failed_checks"][0]["check_name"])
    # The record counts the values the CLI hid, as a reader counts them again in the kept copy.
    assert kept.redacted_values == redacted_value_counts(kept_document) and sum(kept.redacted_values.values()) == 1
    # The CLI says what it hid, since the record does not count it.
    assert "The CLI hid 1 value of this checkov report" in " ".join(capsys.readouterr().err.split())


def test_a_result_whose_rule_id_is_hidden_is_kept_and_counted_as_redacted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A hidden rule id leaves the result unreadable. The contract then reads nothing from the report as silence."""
    rule_id = "AWS-0028"
    redaction = Redaction(policy_from_config(None), [rule_id], TOOL_RUN_DIGESTS)
    (kept,) = keep_scans(_files(tmp_path), (("trivy", PLAN_TRIVY_REPORT),), (), KEPT_PLAN, redaction)
    assert kept.observations.redacted_results >= 1
    assert rule_id.encode() not in (tmp_path / kept.report.path).read_bytes()
    assert "The CLI hid" in " ".join(capsys.readouterr().err.split())


def test_the_project_s_redaction_paths_apply_to_a_kept_report(tmp_path: Path) -> None:
    """A path the project's policy names is hidden in the kept report, as in every other file the record keeps."""
    titles = RedactionConfig(additional_paths=["results.failed_checks[*].check_name"], exempt_paths=[])
    redaction = Redaction(policy_from_config(titles), [], TOOL_RUN_DIGESTS)
    (kept,) = keep_scans(
        _files(tmp_path), (("checkov", SCANNERS / "checkov-terraform-plan.json"),), (), KEPT_PLAN, redaction
    )
    kept_document = json.loads((tmp_path / kept.report.path).read_bytes())
    kept_framework = kept_document if isinstance(kept_document, dict) else kept_document[0]
    assert all(is_redaction_marker(check["check_name"]) for check in kept_framework["results"]["failed_checks"])


def test_the_project_s_redaction_paths_apply_to_each_framework_of_a_report_that_is_a_list(tmp_path: Path) -> None:
    """Checkov writes a list when it ran several frameworks. A path is read from each one."""
    framework = json.loads((SCANNERS / "checkov-terraform-plan.json").read_bytes())
    report = tmp_path / "checkov.json"
    report.write_text(json.dumps([framework]), encoding="utf-8")
    titles = RedactionConfig(additional_paths=["results.failed_checks[*].check_name"], exempt_paths=[])
    (kept,) = keep_scans(
        _files(tmp_path),
        (("checkov", report),),
        (),
        KEPT_PLAN,
        Redaction(policy_from_config(titles), [], TOOL_RUN_DIGESTS),
    )
    (kept_framework,) = json.loads((tmp_path / kept.report.path).read_bytes())
    assert all(is_redaction_marker(check["check_name"]) for check in kept_framework["results"]["failed_checks"])


@pytest.mark.parametrize(
    ("tool", "report", "hidden"),
    [
        ("trivy", PLAN_TRIVY_REPORT, "Results[*].Misconfigurations[*].CauseMetadata"),
        ("checkov", SCANNERS / "checkov-terraform-plan.json", "summary.parsing_errors"),
        ("checkov", SCANNERS / "checkov-terraform-plan.json", "results.failed_checks[*].check_result"),
    ],
    ids=["a trivy result's resource object", "checkov's count of files it could not parse", "a checkov outcome"],
)
def test_a_policy_that_hides_what_a_reader_reads_in_a_report_is_refused(
    tmp_path: Path, tool: str, report: Path, hidden: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """The contract's reader refuses a hidden object, list or count, so a failure can never look like silence."""
    policy = policy_from_config(RedactionConfig(additional_paths=[hidden], exempt_paths=[]))
    with pytest.raises(InvalidInputError, match="report cannot be read: the report hides"):
        keep_scans(_files(tmp_path), ((tool, report),), (), KEPT_PLAN, Redaction(policy, [], TOOL_RUN_DIGESTS))
    assert "The CLI hid" not in capsys.readouterr().err


def test_a_policy_that_hides_a_null_value_keeps_the_report(tmp_path: Path) -> None:
    """A hidden null hides nothing a reader could misread. Checkov often writes no severity."""
    policy = policy_from_config(
        RedactionConfig(additional_paths=["results.failed_checks[*].severity"], exempt_paths=[])
    )
    (kept,) = keep_scans(
        _files(tmp_path),
        (("checkov", SCANNERS / "checkov-terraform-plan.json"),),
        (),
        KEPT_PLAN,
        Redaction(policy, [], TOOL_RUN_DIGESTS),
    )
    assert kept.observations.results


def test_a_report_whose_scanner_version_is_hidden_is_refused(tmp_path: Path) -> None:
    """A binding allows some versions of a scanner, so a report that hides its version cannot be read."""
    policy = policy_from_config(RedactionConfig(additional_paths=["summary.checkov_version"], exempt_paths=[]))
    with pytest.raises(InvalidInputError, match="The checkov report cannot be read"):
        keep_scans(
            _files(tmp_path),
            (("checkov", SCANNERS / "checkov-terraform-plan.json"),),
            (),
            KEPT_PLAN,
            Redaction(policy, [], TOOL_RUN_DIGESTS),
        )


def test_a_report_about_another_plan_is_refused_without_a_warning_that_it_was_kept(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reading = TERRAFORM.read_plan(TERRAFORM_FIXTURES / "plan-create.json")
    secret = reading.sensitive_values[0]
    document = json.loads((SCANNERS / "checkov-terraform-plan.json").read_bytes())
    framework = document if isinstance(document, dict) else document[0]
    for results in framework["results"].values():
        for position, result in enumerate(results):
            result["resource"] = result["resource_address"] = f"aws_s3_bucket.elsewhere_{position}"
    framework["results"]["failed_checks"][0]["check_name"] = f"Ensure the password is not {secret}"
    report = tmp_path / "checkov.json"
    report.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(InvalidInputError, match="is about a resource of the plan"):
        keep_scans(
            _files(tmp_path),
            (("checkov", report),),
            (),
            KEPT_PLAN,
            Redaction(policy_from_config(None), reading.sensitive_values, TOOL_RUN_DIGESTS),
        )
    assert "The CLI hid" not in capsys.readouterr().err


def test_checkov_s_quoted_lines_are_not_in_the_kept_report(tmp_path: Path) -> None:
    """Checkov without --compact quotes the plan lines it checked. The kept copy holds none of them."""
    reading = TERRAFORM.read_plan(TERRAFORM_FIXTURES / "plan-create.json")
    secret = reading.sensitive_values[0]
    document = json.loads((SCANNERS / "checkov-terraform-plan.json").read_bytes())
    framework = document if isinstance(document, dict) else document[0]
    framework["results"]["failed_checks"][0]["code_block"] = [[1, f'"password": "{secret}"']]
    report = tmp_path / "checkov.json"
    report.write_text(json.dumps(document), encoding="utf-8")
    (kept,) = keep_scans(_files(tmp_path), (("checkov", report),), (), KEPT_PLAN, NO_SECRETS)
    text = (tmp_path / kept.report.path).read_text(encoding="utf-8")
    assert secret not in text and "code_block" not in text and "file_abs_path" not in text


def test_a_result_whose_values_are_of_the_wrong_type_is_counted_as_unreadable(tmp_path: Path) -> None:
    """It decides nothing, and the observations say how many results could not be read."""
    broken = tmp_path / "trivy.json"
    broken.write_text(
        json.dumps({"Trivy": {"Version": "1"}, "Results": [{"Type": ["a"], "Misconfigurations": [{}]}]}),
        encoding="utf-8",
    )
    (kept,) = keep_scans(_files(tmp_path), (("trivy", broken),), (), KEPT_PLAN, NO_SECRETS)
    assert kept.observations.results == [] and kept.observations.malformed_results >= 1


def _scanner_evidence(
    tmp_path: Path, compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> tuple[ScannerEvidence, CompiledAssertion, list[RedactedContext]]:
    """Evidence of a Checkov report over the plan fixture, with the starter it binds and that starter's contexts."""
    files = _files(tmp_path)
    scans = keep_scans(files, (("checkov", SCANNERS / "checkov-terraform-plan.json"),), (), KEPT_PLAN, NO_SECRETS)
    rule = next(each for each in compiled.assertions if each.id == "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")
    evidence = ScannerEvidence(
        run,
        Stage.PLAN,
        keep_scanner_check_mappings(files, None, None),
        scans,
        KEPT_PLAN,
        "units/root/artifacts/plan.json",
        frozenset(),
        PROJECT_FILE_SOURCES,
        None,
        None,
    )
    return evidence, rule, plan_contexts(rule, envelope=envelope)


def _keyless(context: RedactedContext) -> RedactedContext:
    """The context, with a subject that names no resource of the plan."""
    document = {**context.document, "subject": {**context.document["subject"], "key": None, "identities": []}}
    return dataclasses.replace(context, document=document)


def test_a_subject_with_no_plan_address_stops_the_stage_rather_than_lose_its_verdict(
    tmp_path: Path, compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    evidence, rule, contexts = _scanner_evidence(tmp_path, compiled, envelope, run)
    with pytest.raises(EvaluatorError, match="a subject has no plan address of its own"):
        evidence.events(rule, [_keyless(contexts[0])])


def test_two_subjects_that_share_one_plan_address_stop_the_stage(
    tmp_path: Path, compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    evidence, rule, contexts = _scanner_evidence(tmp_path, compiled, envelope, run)
    with pytest.raises(EvaluatorError, match="two subjects share one plan address"):
        evidence.events(rule, [contexts[0], contexts[0]])


def test_a_report_whose_results_name_no_resource_is_kept_not_taken_for_another_plan() -> None:
    """Trivy lists the checks that passed about no resource. Such a report shows no plan, so it is not refused as one
    taken of another plan: the contract then reads that it holds no result of the mapped checks."""
    reports = Path(str(VECTORS / "scanner_observations" / "iac"))
    observed = ScannerObservations.model_validate(json.loads((reports / "no_change_trivy.json").read_bytes()))
    assert observed.results and all(result.scanner_address is None for result in observed.results)
    refuse_another_plan(observed.results, report=reports / "no_change_trivy.json", tool="trivy")


def _pinned_checkov(**changes: object) -> InstalledScanner:
    lock = SCANNER_PIN.python_packages["checkov"].locks[0]
    installed = InstalledScanner(
        tool="checkov",
        version=SCANNER_PIN.python_packages["checkov"].version,
        digest=lock.sha256,
        platform=lock.platform,
        python_version=lock.python_version,
        program=Path("python3"),
        program_sha256="b" * 64,
        run_values={},
        run_file_names={},
        exit_codes_when_ran=frozenset({0}),
    )
    return dataclasses.replace(installed, **changes)  # type: ignore[arg-type]


def _cli_report(tmp_path: Path, version: str, parsing_errors: int = 0) -> Path:
    """A Checkov report as the pinned release would write it: the captured one, naming ``version``."""
    document = json.loads((SCANNERS / "checkov-terraform-plan.json").read_bytes())
    document["summary"]["checkov_version"] = version
    document["summary"]["parsing_errors"] = parsing_errors
    report = tmp_path / "checkov-report.json"
    report.write_text(json.dumps(document), encoding="utf-8")
    return report


def test_a_report_a_pinned_scanner_wrote_is_kept_as_one_the_cli_ran(tmp_path: Path) -> None:
    scanner = _pinned_checkov()
    report = _cli_report(tmp_path, scanner.version)
    (kept,) = keep_scans(_files(tmp_path), (), (CliScan(scanner, report),), KEPT_PLAN, NO_SECRETS)
    assert kept.observations.ran_by == "iltero_cli" and kept.ran == scanner


def test_the_record_names_what_ran_on_the_report_of_a_scanner_the_cli_ran(tmp_path: Path) -> None:
    scanner = _pinned_checkov()
    (kept,) = keep_scans(
        _files(tmp_path), (), (CliScan(scanner, _cli_report(tmp_path, scanner.version)),), KEPT_PLAN, NO_SECRETS
    )
    report = ScannerReport.model_validate(scan_report_block(kept))
    assert (report.scanner_digest, report.scanner_platform, report.python_version, report.outbound_network) == (
        "sha256:" + scanner.digest,
        scanner.platform,
        scanner.python_version,
        "not_blocked",
    )
    pinned = iac_scanner_configuration_digest("checkov", "plan")
    assert report.configuration_digest == kept.observations.configuration_digest == pinned
    assert kept.observations.rules_digest is None and report.input_kinds == ["plan"]


def test_a_report_of_a_scanner_the_cli_ran_that_found_nothing_still_names_the_plan_it_read(tmp_path: Path) -> None:
    scanner = _pinned_checkov()
    document = json.loads((SCANNERS / "checkov-terraform-plan.json").read_bytes())
    document["results"] = {name: [] for name in document["results"]}
    document["summary"].update(passed=0, failed=0, skipped=0, checkov_version=scanner.version)
    report_file = tmp_path / "checkov-report.json"
    report_file.write_text(json.dumps(document), encoding="utf-8")
    (kept,) = keep_scans(_files(tmp_path), (), (CliScan(scanner, report_file),), KEPT_PLAN, NO_SECRETS)
    assert kept.observations.results == [] and kept.observations.input_kinds == ["plan"]
    # What the check against the pinned run reads: the one input, and the digest of the run over it.
    report = ScannerReport.model_validate(scan_report_block(kept))
    pinned = iac_scanner_configuration_digest("checkov", "plan")
    assert (report.input_kinds, report.configuration_digest) == (["plan"], pinned)


def test_a_report_naming_another_version_than_the_pinned_one_stops_with_exit_4(tmp_path: Path) -> None:
    scanner = _pinned_checkov()
    report = _cli_report(tmp_path, "3.3.8")
    with pytest.raises(EvaluatorError, match="names version 3.3.8"):
        keep_scans(_files(tmp_path), (), (CliScan(scanner, report),), KEPT_PLAN, NO_SECRETS)


def test_a_pinned_scanner_that_could_not_parse_the_plan_stops_with_exit_4(tmp_path: Path) -> None:
    """The CLI gave the scanner the plan itself, so a parsing error is never read as a pass."""
    scanner = _pinned_checkov()
    report = _cli_report(tmp_path, scanner.version, parsing_errors=1)
    with pytest.raises(EvaluatorError, match="could not parse the plan"):
        keep_scans(_files(tmp_path), (), (CliScan(scanner, report),), KEPT_PLAN, NO_SECRETS)


def test_a_report_a_pinned_scanner_wrote_that_cannot_be_read_stops_with_exit_4(tmp_path: Path) -> None:
    report = tmp_path / "checkov-report.json"
    report.write_text('{"results": 1}', encoding="utf-8")
    with pytest.raises(EvaluatorError, match="The checkov report cannot be read"):
        keep_scans(_files(tmp_path), (), (CliScan(_pinned_checkov(), report),), KEPT_PLAN, NO_SECRETS)


def test_a_scanner_whose_digest_the_pin_does_not_give_stops_with_exit_9(tmp_path: Path) -> None:
    scanner = _pinned_checkov(digest="c" * 64)
    report = _cli_report(tmp_path, scanner.version)
    with pytest.raises(IntegrityError, match="The scanner pin lists no digest"):
        keep_scans(_files(tmp_path), (), (CliScan(scanner, report),), KEPT_PLAN, NO_SECRETS)


def test_two_reports_of_one_scanner_stop_the_stage(tmp_path: Path) -> None:
    """One report speaks for each scanner, so the stage never keeps a second one."""
    scanner = _pinned_checkov()
    report = _cli_report(tmp_path, scanner.version)
    with pytest.raises(EvaluatorError, match="two reports of one scanner"):
        keep_scans(
            _files(tmp_path),
            (("checkov", SCANNERS / "checkov-terraform-plan.json"),),
            (CliScan(scanner, report),),
            KEPT_PLAN,
            NO_SECRETS,
        )


def test_in_a_run_the_server_opened_a_report_and_its_observations_name_the_report_by_its_keyed_digest(
    tmp_path: Path,
) -> None:
    """The record keeps a report only redacted, so in a run the server opened it names the report as given by the
    digest keyed for the run, on the report's line and on the line of the observations read from it."""
    given = SCANNERS / "checkov-terraform-plan.json"
    redaction = Redaction(policy_from_config(None), (), served_digests())
    (checkov,) = keep_scans(_files(tmp_path), (("checkov", given),), (), KEPT_PLAN, redaction)
    keyed = served_digests().given_file(digest(given.read_bytes()))
    report, observations = checkov.entries
    assert keyed.startswith("hmac-sha256:")
    assert report.source is not None and observations.source is not None
    assert report.source["digest"] == observations.source["digest"] == keyed


PAYMENTS_MAPPING = Path(str(VECTORS / "scanner_check_mappings" / "iac")) / "payments.json"
PROJECT_NOT_PUBLIC = Path(str(VECTORS / "assertions")) / "ACME.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml"
DATABASE = "aws_db_instance.payments"


def _verdicts_of_a_failure_on_an_unknown_value(
    tmp_path: Path, rule: CompiledAssertion, envelope: PlanEnvelope, run: RunProvenance, *, project: bool
) -> set[tuple[str, str | None]]:
    """The statuses of the events for a failed ``CKV_AWS_17`` on the database, when the plan leaves its
    ``publicly_accessible`` wholly unknown. The plan has one database. ``project`` applies the project's own mapping
    instead of the shipped one."""
    document = json.loads((SCANNERS / "checkov-terraform-plan.json").read_bytes())
    results = document["results"]
    (passed,) = [each for each in results["passed_checks"] if each["check_id"] == "CKV_AWS_17"]
    results["passed_checks"].remove(passed)
    results["failed_checks"].append({**passed, "check_result": {**passed["check_result"], "result": "FAILED"}})
    tmp_path.mkdir()
    # The project's mapping accepts Checkov 4, and the shipped one Checkov 3.
    document["summary"]["checkov_version"] = "4.0.0" if project else "3.4.3"
    document["summary"]["failed"] += 1
    document["summary"]["passed"] -= 1
    report = tmp_path / "failing.json"
    report.write_text(json.dumps(document), encoding="utf-8")
    files = _files(tmp_path)
    scans = keep_scans(files, (("checkov", report),), (), KEPT_PLAN, NO_SECRETS)
    mapping = project_scanner_check_mapping(PAYMENTS_MAPPING, PAYMENTS_MAPPING.parent) if project else None
    plan = dataclasses.replace(KEPT_PLAN, unknown_paths={DATABASE: ["publicly_accessible"]})
    evidence = ScannerEvidence(
        run,
        Stage.PLAN,
        keep_scanner_check_mappings(files, mapping, None),
        scans,
        plan,
        "units/root/artifacts/plan.json",
        frozenset(),
        PROJECT_FILE_SOURCES,
        None,
        None,
    )
    events = evidence.events(rule, plan_contexts(rule, envelope=envelope))
    return {(event["evaluation"]["status"], event["evaluation"]["status_reason"]) for event in events}


def test_a_failure_on_a_wholly_unknown_value_stays_a_failure_under_the_shipped_and_the_project_mapping(
    tmp_path: Path, compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    shipped = next(each for each in compiled.assertions if each.id == "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")
    own = compile_all(load_assertions([PROJECT_NOT_PUBLIC]).assertions, (), ()).assertions[0]
    assert _verdicts_of_a_failure_on_an_unknown_value(tmp_path / "a", shipped, envelope, run, project=False) == {
        ("fail", None)
    }
    assert _verdicts_of_a_failure_on_an_unknown_value(tmp_path / "b", own, envelope, run, project=True) == {
        ("fail", None)
    }


def test_a_stage_names_the_scanner_pin_exactly_when_the_cli_ran_one_of_its_scanners() -> None:
    by_the_cli = {"scanner_digest": "sha256:" + "a" * 64}
    by_the_pipeline = {"scanner_digest": None}
    assert scanner_pin_digest_of([by_the_pipeline, by_the_cli]) == SCANNER_PIN_DIGEST
    assert scanner_pin_digest_of([by_the_pipeline]) is None
    assert scanner_pin_digest_of([]) is None
