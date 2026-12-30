"""The runtime stage of a local check writes the contract's records, and writes nothing when it refuses."""

from __future__ import annotations

import json
import shutil
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import (
    CANONICALIZATION,
    digest,
    digest_of,
    local_runtime_check_run_id,
    required_assertion_digest,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATION_FILE_REF_ID_FOLDER,
    evaluation_file_path,
    evaluation_file_ref_id,
)
from iltero_schemas.scanner_check_mappings.iac.shipped import SHIPPED_MAPPING
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.run.scanner_check_mappings import project_scanner_check_mapping
from iltero.assurance.iac.runtime.check import stage as stage_module
from iltero.assurance.iac.runtime.check.stage import RuntimeCheckInputs, assure_runtime_check
from iltero.assurance.iac.runtime.report import IacRuntimeCheckReport
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.layout import OutLayout
from iltero.config.schema import RedactionConfig
from iltero.core.exceptions import EvaluatorError, InvalidInputError, UsageError
from iltero.core.exit_codes import ExitCode
from tests.conftest import FIXTURES
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.assurance.iac.runtime.check.local_samples import (
    ACCOUNT,
    ALL_SAMPLES,
    EMPTY,
    FULL,
    NAMING_NO_SELECTED_CATEGORY,
    OBSERVED_AT,
    RAW_REPORT,
    RDS_ASSERTION,
    SAMPLE_COMMIT,
    as_the_samples_were_run,
    sample,
    stage_inputs,
)
from tests.written_vectors import first_difference

_FILE_DIGESTS: dict[str, str] = json.loads(
    (Path(str(VECTORS)) / "runtime_evaluation_files" / "digests.json").read_text(encoding="utf-8")
)
_DIGESTS: dict[str, str] = json.loads((Path(str(VECTORS)) / "records" / "digests.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _the_time_and_the_contract_of_the_samples(monkeypatch: pytest.MonkeyPatch) -> None:
    as_the_samples_were_run(monkeypatch)


def _files(root: Path) -> set[str]:
    return {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}


@pytest.mark.parametrize("name", ALL_SAMPLES)
@pytest.mark.usefixtures("written_as_the_samples")
def test_the_record_and_its_kept_files_are_the_contract_s_byte_for_byte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    record, texts = sample(name)
    assure_runtime_check(stage_inputs(tmp_path, name))
    out = tmp_path / "out"
    written = json.loads((out / "units" / "database" / "car.json").read_bytes())
    assert first_difference(written, record) is None, first_difference(written, record)
    assert digest_of(written) == _DIGESTS[f"iac/{name}.json"]
    for path, text in texts.items():
        assert (out / path).read_bytes() == text.encode(), path
    # Every file the record cites is one the contract's sample cites.
    assert {ref["path"] for ref in written["evidence_refs"]} == set(texts)


@pytest.mark.parametrize("name", ALL_SAMPLES)
def test_record_verify_accepts_the_record_and_a_changed_kept_file_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    assure_runtime_check(stage_inputs(tmp_path, name))
    unit = tmp_path / "out" / "units" / "database"
    assert (
        verify_record(
            load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    evaluations = unit / "runtime" / "evaluations" / "001.json"
    evaluations.write_bytes(evaluations.read_bytes().replace(b"subject_unresolved", b"subject_unresolvee"))
    assert verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems


@pytest.mark.parametrize("name", ALL_SAMPLES)
def test_a_local_check_exits_6_and_never_reads_as_a_pass(tmp_path: Path, name: str) -> None:
    outcome = assure_runtime_check(stage_inputs(tmp_path, name))
    assert outcome.exit_code is ExitCode.COVERAGE_GAP
    assert outcome.summary["verdict"]["value"] == "incomplete"
    assert outcome.summary["outcome"] != "passed"
    assert outcome.problem is None and outcome.summary["problem"] is None


def test_a_check_of_no_assertion_still_exits_6(tmp_path: Path) -> None:
    inputs = stage_inputs(tmp_path, FULL)
    text = RDS_ASSERTION.read_text(encoding="utf-8")
    other = tmp_path / "plan-only.yaml"
    other.write_text(
        text.replace("stages: [runtime]", "stages: [plan]").replace(
            "ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED", "ACME.IAC.RESOURCE.AWS.RDS.PLAN_ONLY"
        ),
        encoding="utf-8",
    )
    outcome = assure_runtime_check(_with(inputs, assertion_paths=[other]))
    assert outcome.exit_code is ExitCode.COVERAGE_GAP
    assert outcome.summary["evaluations"] == 0


def _with(inputs: RuntimeCheckInputs, **changes: Any) -> RuntimeCheckInputs:
    return replace(inputs, **changes)


def test_the_record_and_the_unresolved_document_name_the_same_run(tmp_path: Path) -> None:
    assure_runtime_check(stage_inputs(tmp_path, FULL))
    unit = tmp_path / "out" / "units" / "database"
    car = json.loads((unit / "car.json").read_bytes())
    unresolved = json.loads((unit / "runtime" / "unresolved-resources.json").read_bytes())
    assert (
        unresolved["run"] == car["run"]["id"] == json.loads((tmp_path / "out" / "run.json").read_bytes())["run"]["id"]
    )


def test_two_different_readings_never_share_a_run_id(tmp_path: Path) -> None:
    ids = {}
    for name in ALL_SAMPLES:
        sub = tmp_path / name
        sub.mkdir()
        assure_runtime_check(stage_inputs(sub, name))
        ids[name] = json.loads((sub / "out" / "units" / "database" / "car.json").read_bytes())["run"]["id"]
    assert len(set(ids.values())) == 3
    assert ids[EMPTY] != ids[FULL] != ids[NAMING_NO_SELECTED_CATEGORY]


def test_two_checks_of_the_same_reading_at_other_times_have_other_run_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = []
    for index, moment in enumerate(("2026-12-04T21:10:00.000Z", "2026-12-04T21:11:00.000Z")):
        monkeypatch.setattr(stage_module, "now_rfc3339_milliseconds", lambda moment=moment: moment)
        sub = tmp_path / str(index)
        sub.mkdir()
        assure_runtime_check(stage_inputs(sub, EMPTY))
        ids.append(json.loads((sub / "out" / "units" / "database" / "car.json").read_bytes())["run"]["id"])
    assert ids[0] != ids[1]


def test_the_run_id_follows_the_rule_of_the_stage(tmp_path: Path) -> None:
    assure_runtime_check(stage_inputs(tmp_path, FULL))
    car = json.loads((tmp_path / "out" / "units" / "database" / "car.json").read_bytes())
    stage = car["stages"]["runtime"]
    mappings = [entry["digest"] for entry in car["evidence_refs"] if entry["ref_id"].endswith("mapping.json")]
    index = json.loads((tmp_path / "out" / stage["assertions"]["index"]).read_bytes())
    assert car["run"]["id"] == local_runtime_check_run_id(
        reading_digest=stage["redaction"]["input"]["digest"],
        environment="staging",
        commit=SAMPLE_COMMIT,
        assertions_digest=required_assertion_digest(
            (each["id"], each["version"], each["document_digest"]) for each in index["assertions"]
        ),
        scanner_check_mapping_digests=mappings,
        observed_at=OBSERVED_AT,
    )


def test_a_folder_that_holds_files_is_refused_and_left_as_it_was(tmp_path: Path) -> None:
    assure_runtime_check(stage_inputs(tmp_path, FULL))
    before = {name: (tmp_path / "out" / name).read_bytes() for name in _files(tmp_path / "out")}
    with pytest.raises(UsageError, match="Give a new folder with --out"):
        assure_runtime_check(stage_inputs(tmp_path, EMPTY))
    assert {name: (tmp_path / "out" / name).read_bytes() for name in _files(tmp_path / "out")} == before


def test_the_evaluations_are_kept_in_files_that_the_register_names_and_the_record_lists_no_event(
    tmp_path: Path,
) -> None:
    assure_runtime_check(stage_inputs(tmp_path, FULL))
    out = tmp_path / "out"
    car = json.loads((out / "units" / "database" / "car.json").read_bytes())
    assert car["events"] is None and car["stages"]["runtime"]["events"] is None
    assert not (out / "units" / "database" / "runtime" / "events.json").exists()
    refs = car["evidence_refs"]
    kept = [ref for ref in refs if ref["ref_id"].startswith(EVALUATION_FILE_REF_ID_FOLDER)]
    files = car["change"]["evaluations"]["files"]
    assert [ref["ref_id"] for ref in kept] == [evaluation_file_ref_id(n) for n in range(1, len(files) + 1)]
    assert [ref["path"] for ref in kept] == [evaluation_file_path("database", n) for n in range(1, len(files) + 1)]
    assert [ref["digest"] for ref in kept] == [each["digest"] for each in files]
    assert all(ref["canonicalization"] == CANONICALIZATION and ref["media_type"] == "application/json" for ref in kept)
    # The register lists its entries in order of their paths, then of their names.
    keys = [(ref["path"].encode(), ref["ref_id"].encode()) for ref in refs]
    assert keys == sorted(keys)


@pytest.mark.parametrize("name", ALL_SAMPLES)
def test_the_first_evaluation_file_has_the_digest_the_contract_gives_it(tmp_path: Path, name: str) -> None:
    assure_runtime_check(stage_inputs(tmp_path, name))
    data = (tmp_path / "out" / evaluation_file_path("database", 1)).read_bytes()
    assert digest(data) == _FILE_DIGESTS[f"{name}.json"]


def test_a_hidden_account_and_hidden_names_reach_no_file_and_the_report_says_so(tmp_path: Path) -> None:
    policy = policy_from_config(
        RedactionConfig(additional_paths=["cloud.account.uid", "resources[*].uid"], exempt_paths=[])
    )
    assure_runtime_check(stage_inputs(tmp_path, FULL, policy=policy))
    out = tmp_path / "out"
    assert not any(ACCOUNT.encode() in (out / name).read_bytes() for name in _files(out))
    record = load_record(out / "units" / "database")
    rows = dict(IacRuntimeCheckReport().change_rows(record))
    unresolved = rows["Resources not resolved to any unit"]
    assert "0 resources" not in unresolved
    assert "redaction hid" in unresolved and "does not mean the reading named none" in unresolved
    assert "redaction hid" in rows["Accounts and regions the findings name"]


def test_a_reading_that_names_nothing_without_hidden_values_says_none_without_the_warning(tmp_path: Path) -> None:
    assure_runtime_check(stage_inputs(tmp_path, EMPTY))
    record = load_record(tmp_path / "out" / "units" / "database")
    rows = dict(IacRuntimeCheckReport().change_rows(record))
    assert "redaction hid" not in rows["Resources not resolved to any unit"]


def test_a_folder_a_check_finished_in_meanwhile_is_refused_under_the_locks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assure_runtime_check(stage_inputs(tmp_path, FULL))
    car_file = tmp_path / "out" / "units" / "database" / "car.json"
    finished = car_file.read_bytes()
    real = stage_module._refuse_a_folder_in_use
    calls: list[int] = []

    def blind_the_first_time(layout: OutLayout) -> None:
        calls.append(1)
        if len(calls) > 1:
            real(layout)

    monkeypatch.setattr(stage_module, "_refuse_a_folder_in_use", blind_the_first_time)
    with pytest.raises(UsageError, match="Give a new folder with --out"):
        assure_runtime_check(stage_inputs(tmp_path, EMPTY))
    assert len(calls) == 2 and car_file.read_bytes() == finished


def test_the_message_for_a_folder_in_use_is_true_when_the_run_came_from_another_unit(tmp_path: Path) -> None:
    assure_runtime_check(replace(stage_inputs(tmp_path, FULL), unit="other"))
    with pytest.raises(UsageError, match="already holds a run, or files an earlier check left for the unit 'database'"):
        assure_runtime_check(stage_inputs(tmp_path, EMPTY))


def test_a_record_that_does_not_read_back_is_refused_and_no_record_is_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = stage_module.keep_unresolved_resources

    def changed_after_it_was_registered(*args: Any) -> Any:
        entry = real(*args)
        (tmp_path / "out" / entry.path).write_bytes(b"{}")
        return entry

    monkeypatch.setattr(stage_module, "keep_unresolved_resources", changed_after_it_was_registered)
    with pytest.raises(EvaluatorError, match="the CLI wrote no record"):
        assure_runtime_check(stage_inputs(tmp_path, FULL))
    assert not {name for name in _files(tmp_path / "out") if name.endswith(("car.json", "run.json", "unit.json"))}


def test_the_account_in_the_name_of_the_report_reaches_no_file_record_report_or_message(tmp_path: Path) -> None:
    named = tmp_path / f"prowler-output-{ACCOUNT}.ocsf.json"
    named.write_text(json.dumps(RAW_REPORT), encoding="utf-8")
    policy = policy_from_config(
        RedactionConfig(additional_paths=["cloud.account.uid", "resources[*].uid"], exempt_paths=[])
    )
    outcome = assure_runtime_check(stage_inputs(tmp_path, FULL, policy=policy, report=named))
    out = tmp_path / "out"
    assert not any(ACCOUNT.encode() in (out / name).read_bytes() for name in _files(out))
    unit = out / "units" / "database"
    car = json.loads((unit / "car.json").read_bytes())
    assert {ref["source"]["name"] for ref in car["evidence_refs"] if ref["source"]} == {"scanner-report.json"}
    assert ACCOUNT not in json.dumps(outcome.summary)
    record = load_record(unit)
    rows = IacRuntimeCheckReport().change_rows(record)
    assert ACCOUNT not in json.dumps(rows)
    assert (
        verify_record(
            load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


def test_a_report_with_nothing_hidden_still_names_the_file_it_came_from(tmp_path: Path) -> None:
    assure_runtime_check(stage_inputs(tmp_path, FULL))
    car = json.loads((tmp_path / "out" / "units" / "database" / "car.json").read_bytes())
    assert [ref["source"]["name"] for ref in car["evidence_refs"] if ref["source"]] == ["report.ocsf.json"] * 2


def _project_mapping(tmp_path: Path) -> Any:
    own = _prowler_check(SHIPPED_MAPPING)
    own["rule_ids"] = ["a_check_the_project_maps"]
    path = tmp_path / "mapping.json"
    path.write_text(
        json.dumps(
            {
                "apiVersion": "iltero.com/v1",
                "kind": "ScannerCheckMapping",
                "metadata": {"id": "ACME.SCANNER_CHECKS.RUNTIME", "version": "1.0.0"},
                "spec": {
                    "assertion_mappings": [
                        {
                            "assertion": {
                                "id": "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED",
                                "version": "1.0.0",
                                "digest": "sha256:" + "a" * 64,
                            },
                            "scanner_checks": [own],
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    return project_scanner_check_mapping(path, tmp_path)


def _prowler_check(mapping: Any) -> dict[str, Any]:
    for entry in mapping.spec.assertion_mappings:
        for checks in entry.scanner_checks:
            if checks.tool == "prowler" and checks.stage is Stage.RUNTIME:
                return dict(checks.model_dump(mode="json", by_alias=True))
    raise AssertionError("the shipped mapping has no runtime check of prowler")


def test_a_project_scanner_check_mapping_is_kept_applied_and_verified(tmp_path: Path) -> None:
    mapping = _project_mapping(tmp_path)
    assure_runtime_check(replace(stage_inputs(tmp_path, FULL), scanner_check_mapping=mapping))
    unit = tmp_path / "out" / "units" / "database"
    car = json.loads((unit / "car.json").read_bytes())
    mappings = car["stages"]["runtime"]["scanners"]["scanner_check_mappings"]
    assert [each["origin"] for each in mappings] == ["file", "shipped"]
    assert (unit / "runtime" / "project-scanner-check-mapping.json").is_file()
    assert (
        verify_record(
            load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


def _policy_folder(tmp_path: Path, stage: str) -> Path:
    folder = tmp_path / f"policy-{stage}"
    shutil.copytree(FIXTURES / "rego" / "acme", folder)
    manifest = folder / "manifest.yaml"
    manifest.write_text(manifest.read_text(encoding="utf-8").replace("stage: plan", f"stage: {stage}"))
    return folder


@requires_opa
def test_a_hand_written_policy_declared_for_the_runtime_stage_is_refused(tmp_path: Path) -> None:
    inputs = replace(
        stage_inputs(tmp_path, FULL),
        custom_policy_paths=[_policy_folder(tmp_path, "runtime")],
        opa_path=Path(OVERRIDE) if OVERRIDE else None,
    )
    with pytest.raises(InvalidInputError, match="a hand-written policy is never for the runtime stage"):
        assure_runtime_check(inputs)
    assert not (tmp_path / "out" / "units" / "database" / "runtime").exists()


@requires_opa
def test_a_hand_written_policy_declared_for_another_stage_does_not_stop_the_check(tmp_path: Path) -> None:
    inputs = replace(
        stage_inputs(tmp_path, FULL),
        custom_policy_paths=[_policy_folder(tmp_path, "plan")],
        opa_path=Path(OVERRIDE) if OVERRIDE else None,
    )
    assert assure_runtime_check(inputs).exit_code is ExitCode.COVERAGE_GAP
