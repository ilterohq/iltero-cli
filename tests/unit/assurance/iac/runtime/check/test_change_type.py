"""The adapter of the runtime check: one stage, and the refusals that come before any file is read."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.models.common.event import Executor
from iltero_schemas.opa import EVALUATOR_MEMORY_BYTES, EVALUATOR_TIMEOUT_SECONDS

from iltero.assurance.change_types.protocol import ChangeTypeAdapter, check_stage
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.iac.runtime.check import change_type as change_type_module
from iltero.assurance.iac.runtime.check.change_type import IacRuntimeCheckChange, RuntimeCheckFiles, runtime_inputs
from iltero.assurance.run.attribution import Placement
from iltero.assurance.run.origin import RunOrigin, local_origin
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.server_reply import NO_REPLY
from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.iac.runtime.check.local_samples import FULL, RDS_ASSERTION, SAMPLE_COMMIT, report_for
from tests.unit.assurance.run.test_origin import _rules, _terms


def _request(tmp_path: Path, origin: RunOrigin | None = None, **changes: object) -> AssureRequest:
    request = AssureRequest(
        out_dir=tmp_path / "out",
        unit="database",
        environment="staging",
        config=None,
        assertions=[RDS_ASSERTION],
        custom_policies=[],
        scans=(),
        advisory=False,
        scratch=tmp_path / "scratch",
        scratch_dir=tmp_path / "state",
        opa_path=None,
        sandbox=Sandbox(timeout_seconds=EVALUATOR_TIMEOUT_SECONDS, memory_bytes=EVALUATOR_MEMORY_BYTES),
        origin=local_origin(advisory=False) if origin is None else origin,
        signing_keys_source=signing_keys_source(),
    )
    return dataclasses.replace(request, **changes)


@pytest.fixture(autouse=True)
def _a_project_at_one_commit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "scratch").mkdir()
    source = Source.model_validate(
        {
            "commit": {"sha": SAMPLE_COMMIT},
            "pull_request": None,
            "ref": {"name": "main", "type": "branch"},
            "repository": None,
            "vcs": "git",
        }
    )
    monkeypatch.setattr(change_type_module, "placement_of", lambda project: Placement(tmp_path, "."))
    monkeypatch.setattr(change_type_module, "source_of", lambda placement, *, scratch: source)
    monkeypatch.setattr(change_type_module, "project_tree_of", lambda placement, commit, *, scratch: {"id": "a" * 40})
    monkeypatch.setattr(
        change_type_module, "executor_of", lambda: Executor(type="human", provider="local", ci_run_id=None)
    )


def _files(tmp_path: Path) -> RuntimeCheckFiles:
    return RuntimeCheckFiles(scanner="prowler", report=report_for(tmp_path, FULL), scanner_check_mapping=None)


def test_the_adapter_satisfies_the_protocol_and_has_the_runtime_stage_only() -> None:
    adapter: ChangeTypeAdapter[RuntimeCheckFiles] = IacRuntimeCheckChange()
    assert list(adapter.stages) == [Stage.RUNTIME]


def test_another_stage_is_a_usage_error(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="does not evaluate the 'plan' stage. It evaluates: runtime"):
        check_stage(IacRuntimeCheckChange(), Stage.PLAN, _request(tmp_path), _files(tmp_path))


def test_the_runtime_stage_runs_from_the_request_and_never_exits_0(tmp_path: Path) -> None:
    outcome = check_stage(IacRuntimeCheckChange(), Stage.RUNTIME, _request(tmp_path), _files(tmp_path))
    assert outcome.exit_code is ExitCode.COVERAGE_GAP
    car = json.loads((tmp_path / "out" / "units" / "database" / "car.json").read_bytes())
    assert car["run"]["opened_by"] == "local" and car["subject"]["environment"]["name"] == "staging"


@pytest.mark.parametrize(
    ("changes", "option"),
    [({"advisory": True}, "--advisory"), ({"scans": (("prowler", Path("report.json")),)}, "--scanner-report")],
)
def test_an_option_the_runtime_stage_has_no_use_for_is_refused_before_anything_is_written(
    tmp_path: Path, changes: dict[str, object], option: str
) -> None:
    with pytest.raises(UsageError, match=option):
        runtime_inputs(_request(tmp_path, **changes), _files(tmp_path))
    assert not (tmp_path / "out").exists()


def test_the_policy_the_project_declares_goes_to_the_stage_which_refuses_only_one_for_the_runtime_stage(
    tmp_path: Path,
) -> None:
    policy = tmp_path / "policy"
    policy.mkdir()
    inputs = runtime_inputs(_request(tmp_path, custom_policies=[policy]), _files(tmp_path))
    assert inputs.custom_policy_paths == [policy]


def test_a_run_the_server_opened_is_refused(tmp_path: Path) -> None:
    served = RunOrigin(_terms(), _rules(), NO_REPLY)
    with pytest.raises(UsageError, match="cannot run in a run the server opened"):
        runtime_inputs(_request(tmp_path, served), _files(tmp_path))
