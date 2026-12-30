"""``iltero iac check`` in a linked project: a run the server opens or joins, held to its run settings.

The server is a transport that serves a bundle signed with a throwaway key,
and the trusted set names that key. No evaluator runs here, so every check
is recorded as not evaluated; the verdicts themselves are tested with the
real evaluator elsewhere.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.canonical import change_digest
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR

from iltero import cli
from iltero.assurance.iac.readings import PlanDigest
from iltero.assurance.iac.run import plan_stage, post_deploy_stage, pre_deploy_stage
from iltero.cloud import submit
from iltero.cloud.iac import session
from iltero.cloud.transport import Transport
from iltero.core.exit_codes import ExitCode
from tests.conftest import PROJECT_CONFIG, TERRAFORM_FIXTURES, git_project, github_event
from tests.signing_keys_helper import trust_keys
from tests.unit.cloud.conftest import (
    DEPLOY_WORKFLOW,
    JOB_ID,
    RUN_DIGEST_KEY_VALUE,
    RUN_ID,
    RUN_TOKEN_VALUE,
    STACK_ID,
    STACK_REPOSITORY,
    Server,
    json_response,
    outcome_for,
    run_terms,
    runner_issues,
    served_exceptions_for,
    served_verified_source,
)
from tests.unit.cloud.signing import DESCRIPTOR, MAPPING_DESCRIPTOR, pinned_mapping, signed, trusted_keys
from tests.unit.commands.iac.test_iac_check_post_verify import QUIET, post_verify

PLAN = TERRAFORM_FIXTURES / "plan-create.json"
APPLY = TERRAFORM_FIXTURES / "apply"
# The fixture apply started on 2026-09-23 (UTC). A plan stage has to run before its apply starts.
BEFORE_THE_APPLY = "2026-09-22T00:00:00.000Z"
# The path the job asks the server for its stage's run token on.
_TOKENS = "/v1/runs/tokens"
# The pipeline run the server verified the job in, as the run's terms name it.
JOB_RUN_ID = run_terms()["ci_identity"]["ci_run_id"]


def _head(project: Path) -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=project, capture_output=True, text=True, check=True
    ).stdout.strip()


def _terms(commit: str, stage: str = "plan", **pins: Any) -> dict[str, Any]:
    """The run's terms for ``stage``, for a job on ``commit``: pinned to ``DESCRIPTOR``, owing all of it."""
    owed = [(a.id, a.version, a.digest) for a in DESCRIPTOR.assertions]
    answer = run_terms(stage=stage)
    answer["ci_identity"] |= {"commit": commit, "job_workflow_commit": commit}
    answer["run_settings"] |= {
        "bundle": {"content_digest": DESCRIPTOR.content_digest, "tarball_digest": DESCRIPTOR.tarball_digest},
        "required_assertions": [dict(zip(("id", "version", "digest"), item, strict=True)) for item in owed],
        "required_assertion_digest": required_assertion_digest(owed),
        "minimum_cli_version": DESCRIPTOR.minimum_cli_version,
        "scanner_check_mapping": pinned_mapping(MAPPING_DESCRIPTOR),
        **pins,
    }
    return answer


class Tracked:
    """A CI job in a linked project: its project, its identity token, and its server.

    The server answers the job's request for a run token with ``self.terms``, whether the request opened the run
    (``self.opened``), and a run token. It serves the bundle, and the reply of the terms' run and stage
    (``self.reply`` when set).
    """

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        *,
        evaluator: bool = False,
    ) -> None:
        self.tmp_path = tmp_path
        self.monkeypatch = monkeypatch
        self.capsys = capsys
        # Whether a test has set the server's answers to uploads, and whether the project is still linked.
        self.uploads_answered = False
        self.linked = True
        self.project = git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED", linked=True)
        monkeypatch.chdir(self.project)
        if not evaluator:
            monkeypatch.setattr(plan_stage, "resolve_opa", lambda override: None)
            monkeypatch.setattr(post_deploy_stage, "resolve_opa", lambda override: None)
            monkeypatch.setattr(pre_deploy_stage, "resolve_opa", lambda override: None)
        monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
        monkeypatch.delenv("ILTERO_ID_TOKEN", raising=False)
        runner_issues(monkeypatch, {"check_run_id": int(JOB_ID)})
        monkeypatch.setenv("ILTERO_API_URL", "https://api.example.test/v1")
        trust_keys(monkeypatch, trusted_keys())
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        github_event(tmp_path, monkeypatch, {"ref": "refs/heads/main"})
        monkeypatch.setenv("GITHUB_RUN_ID", JOB_RUN_ID)
        monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
        self.serve_terms(_terms(_head(self.project)))
        self.descriptor = DESCRIPTOR.model_dump(mode="json", by_alias=True)
        self.mapping_descriptor = MAPPING_DESCRIPTOR.model_dump(mode="json", by_alias=True)
        self.server = Server(
            {
                ("POST", _TOKENS): lambda request: json_response(200, self.credentials()),
                ("GET", "/v1/assurance/bundle"): lambda request: json_response(200, self.descriptor),
                ("GET", "/v1/assurance/scanner/check/mapping"): lambda request: json_response(
                    200, self.mapping_descriptor
                ),
                ("POST", "/v1/assurance/replies"): lambda request: json_response(200, self.served_reply()),
            }
        )

        def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
            return self.server.transport()

        monkeypatch.setattr(session, "Transport", transport)

    reply: dict[str, Any] | None = None
    opened: bool = True
    # The exceptions the server serves the plan stage of the run, when a test sets them.
    exceptions: tuple[dict[str, Any], ...] = ()

    def served_reply(self) -> dict[str, Any]:
        """The reply the server serves: ``self.reply`` when set, else every part unknown for the terms' run.

        They are issued for the change of the plan the unit's record names, as the server derives it.
        """
        if self.reply is not None:
            return self.reply
        pins = self.terms["run_settings"]
        unknown = {"__unknown": True, "reason": "not_supplied_by_the_server"}
        car = self.record()
        checked = PlanDigest.of(car.change.plan).as_checked_content()
        change = change_digest("iac_change", "root", car.subject.environment_name, checked)
        return {
            "apiVersion": "iltero.com/v1",
            "kind": "AssuranceReply",
            "run_id": self.terms["run_id"],
            "stage": self.terms["stage"],
            "scope": {
                "stack_id": pins["stack_id"],
                "environment_key": pins["environment_key"],
                "application_key": None,
                "change_digest": change,
            },
            "issued_at": self.terms["server_time"],
            "approvals": unknown,
            "evaluations": unknown,
            "verified_source": unknown if self.terms["stage"] == "pre_deploy" else None,
            "attestation_outcome": None,
            "accepted_build": None,
            "commit_review": unknown if self.terms["stage"] == "pre_deploy" else None,
            "apply_job_details": unknown if self.terms["stage"] == "pre_deploy" else None,
        }

    def verified_source(self) -> dict[str, Any]:
        """What the server verified from the identity of the pre-deploy job, when a test serves it."""
        return served_verified_source(
            self.terms["ci_identity"]["commit"],
            JOB_RUN_ID,
            repository=STACK_REPOSITORY,
            repository_id=self.terms["ci_identity"]["repository_id"],
            path=DEPLOY_WORKFLOW,
        )

    def serve_terms(self, terms: dict[str, Any]) -> None:
        """Have the server answer the run token request with ``terms``."""
        self.terms = terms

    def credentials(self) -> dict[str, Any]:
        """The server's answer to the job's request for a run token: the terms, whether it opened the run, the token."""
        return {
            **self.terms,
            "opened": self.opened,
            "run_token": RUN_TOKEN_VALUE,
            "run_digest_key": RUN_DIGEST_KEY_VALUE,
            "units_without_applied_identities": [],
            "current_units_known_from": None,
            "served_exceptions": served_exceptions_for(self.terms, *self.exceptions),
        }

    def follow_requests(self, **pins: Any) -> None:
        """Answer every request as a server that keeps one run per environment would, under the run settings ``pins``.

        A token request gets the terms of the stage and environment it names. A reply request gets every part
        unknown, issued for the change of the unit and plan it names.
        """
        commit = _head(self.project)

        def token(request: httpx.Request) -> httpx.Response:
            asked = json.loads(request.content)
            terms = _terms(commit, stage=asked["stage"], **pins)
            terms["run_settings"]["environment_key"] = asked["environment_key"]
            self.serve_terms(terms)
            return json_response(200, self.credentials())

        def reply(request: httpx.Request) -> httpx.Response:
            asked = json.loads(request.content)
            unit, checked = asked["unit"], asked["checked_content"]
            pinned = self.terms["run_settings"]
            change = change_digest("iac_change", unit, pinned["environment_key"], checked)
            unknown = {"__unknown": True, "reason": "not_supplied_by_the_server"}
            scope = {
                "stack_id": pinned["stack_id"],
                "environment_key": pinned["environment_key"],
                "application_key": None,
                "change_digest": change,
            }
            served = {"apiVersion": "iltero.com/v1", "kind": "AssuranceReply", "run_id": self.terms["run_id"]}
            served |= {"stage": self.terms["stage"], "scope": scope, "issued_at": self.terms["server_time"]}
            return json_response(
                200,
                served
                | {
                    "approvals": unknown,
                    "evaluations": unknown,
                    "verified_source": unknown if self.terms["stage"] == "pre_deploy" else None,
                    "attestation_outcome": None,
                    "accepted_build": None,
                    "commit_review": unknown if self.terms["stage"] == "pre_deploy" else None,
                    "apply_job_details": unknown if self.terms["stage"] == "pre_deploy" else None,
                },
            )

        self.server.routes[("POST", _TOKENS)] = token
        self.server.routes[("POST", "/v1/assurance/replies")] = reply

    def serve(self, descriptor: dict[str, Any]) -> None:
        """Have the server serve ``descriptor`` as the run's bundle."""
        self.descriptor = descriptor

    def tracked(
        self, *argv: str, stage: tuple[str, ...] = ("--stage", "plan", "--plan", str(PLAN)), upload: bool = True
    ) -> tuple[int, str]:
        """Run ``iac check`` in the tracked run of the job, for the environment the run settings name."""
        return self.run("--environment", "production", *argv, stage=stage, upload=upload)

    def unlink(self) -> None:
        """Remove the project's link to the server, so every stage runs in a local run."""
        self.linked = False
        (self.project / ".iltero" / "config.yml").write_text(PROJECT_CONFIG, encoding="utf-8")

    def local(self, *argv: str, stage: tuple[str, ...] = ("--stage", "plan", "--plan", str(PLAN))) -> tuple[int, str]:
        """Run ``iac check --local`` as on a developer's machine: with no CI job, then back in the job."""
        self.monkeypatch.delenv("GITHUB_ACTIONS")
        try:
            return self.run("--local", *argv, stage=stage)
        finally:
            self.monkeypatch.setenv("GITHUB_ACTIONS", "true")

    def accept_uploads(self, *different: str, **answers: tuple[str, str | None]) -> Server:
        """Answer every upload as kept, and keep each request. ``answers`` gives another answer for a route by name:
        ``events``, ``identity`` or ``record``. ``different`` names the routes where the server also keeps other content
        from the same attempt."""
        routes = {"events": "events", "identity": "resource/identities", "record": "records"}
        named = {*answers, *different}
        assert named <= set(routes), f"no upload route named {sorted(named - set(routes))}"

        def answering(name: str) -> Callable[[httpx.Request], httpx.Response]:
            answer = answers.get(name, ("accepted", None))
            return lambda request: outcome_for(request, lambda index: answer, different_in_attempt=name in different)

        server = Server({("POST", f"/v1/assurance/{path}"): answering(name) for name, path in routes.items()})

        def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
            return server.transport()

        self.monkeypatch.setattr(submit, "Transport", transport)
        self.uploads_answered = True
        return server

    def run(
        self, *argv: str, stage: tuple[str, ...] = ("--stage", "plan", "--plan", str(PLAN)), upload: bool = True
    ) -> tuple[int, str]:
        """Run ``iac check`` in the job.

        A plan stage of a run the server opens must send its record. So a plan stage of a linked project outside
        ``--local`` is given ``--upload``, unless ``upload`` is false. The server accepts every upload, unless a test
        sets its own answers with ``accept_uploads``.
        """
        given = [*stage, *argv]
        planned = any(a == "--stage" and b == "plan" for a, b in zip(given, given[1:], strict=False))
        if upload and self.linked and planned and "--local" not in given and "--upload" not in given:
            if not self.uploads_answered:
                self.accept_uploads()
            argv = (*argv, "--upload")
        full = ["iltero", "--scratch-dir", str(self.tmp_path / "state"), "iac", "check", *stage]
        full += ["--out", str(self.tmp_path / "out"), *argv]
        self.monkeypatch.setattr(sys, "argv", full)
        code = cli._run()
        captured = self.capsys.readouterr()
        return code, captured.out + captured.err

    def record(self) -> CAR:
        return CAR.model_validate(json.loads((self.tmp_path / "out" / "units" / "root" / "car.json").read_bytes()))


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    return Tracked(tmp_path, monkeypatch, capsys)


def test_the_record_is_of_the_run_the_server_opened(tracked: Tracked) -> None:
    code, output = tracked.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    car = tracked.record()
    assert (car.run.id, car.run.opened_by) == (RUN_ID, "server")
    assert car.run.opened_by == "server"
    # The server's run settings say the environment is production, and the record says so too.
    assert car.subject.environment is not None and car.subject.environment.production is True
    stage = next(iter(car.stages.values()))
    assert stage.coverage.assertions_required.origin == "server_pinned"
    assert {event.provenance.assertion_source for event in car.events} == {"server_bundle"}
    assert {event.provenance.run.id for event in car.events} == {RUN_ID}


def test_the_record_carries_none_of_the_server_s_messages(tracked: Tracked) -> None:
    """The pins, the verified CI job and the token times stay with the server. Only it can confirm them."""
    code, output = tracked.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    document = json.loads((tracked.tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    assert "run_settings" not in document
    for stage in document["stages"].values():
        assert not {"ci_identity", "access_window", "job_check", "reply_received"} & set(stage)


def test_the_summary_says_the_server_classified_the_environment_as_production(tracked: Tracked) -> None:
    code, output = tracked.tracked()
    assert (
        code in (ExitCode.COVERAGE_GAP, ExitCode.OK)
        and "The server classified the environment as production." in output
    )


def test_every_input_of_a_tracked_run_says_what_its_run_settings_say_about_production(tracked: Tracked) -> None:
    tracked.tracked()
    contexts = list((tracked.tmp_path / "out" / "units" / "root" / "plan" / "contexts").iterdir())
    assert contexts
    for path in contexts:
        assert json.loads(path.read_bytes())["organization_scope"]["environment"] == {
            "name": "production",
            "production": True,
            "allowed_pipeline_definitions": [],
        }


def test_the_record_keeps_the_served_bundle(tracked: Tracked) -> None:
    tracked.tracked()
    kept = [ref for ref in tracked.record().evidence_refs if ref.ref_id == "plan/bundle.tar.gz"]
    assert len(kept) == 1 and kept[0].digest == DESCRIPTOR.tarball_digest


def test_a_run_the_server_opened_blocks_on_a_value_known_only_after_the_deployment(tracked: Tracked) -> None:
    """The project's own choice is not read. Until the run settings say otherwise, the gate blocks on such a check."""
    code, output = tracked.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    plan = tracked.record().stages[Stage.PLAN]
    assert (plan.values_known_after_deployment, plan.postponed_checks) == ("block", None)


def test_the_project_s_assertion_settings_are_not_used(tracked: Tracked) -> None:
    code, output = tracked.tracked()
    assert "does not use the project's assertion settings" in output
    assert {event.assertion.id for event in tracked.record().events} != {
        "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED"
    }


@pytest.mark.parametrize(
    "option",
    [
        ("--assertions", "assertions"),
        ("--advisory",),
    ],
    ids=lambda o: o[0],
)
def test_an_option_the_run_settings_decide_is_refused_before_anything_is_sent(
    option: tuple[str, ...], tracked: Tracked
) -> None:
    code, output = tracked.tracked(*option)
    assert code == ExitCode.USAGE_ERROR and "A run the server opened does not accept" in output
    assert ", ".join(name for name in option if name.startswith("--")) in output
    assert tracked.server.requests == []


def test_a_tracked_check_needs_the_environment(tracked: Tracked) -> None:
    code, output = tracked.run()
    assert code == ExitCode.USAGE_ERROR and "--environment" in output
    assert tracked.server.requests == []


def test_an_environment_the_server_cannot_accept_is_refused_before_the_identity_token_is_fetched(
    tracked: Tracked,
) -> None:
    """The CLI checks `--environment` against the contract's rule for environment names, so it refuses `Production`
    before it asks the CI system for an identity token."""
    asked = runner_issues(tracked.monkeypatch, {"check_run_id": int(JOB_ID)})
    code, output = tracked.run("--environment", "Production")
    # The usage error is drawn in a box, which may wrap the message at any width.
    flat = " ".join(output.replace("\u2502", " ").split())
    assert code == ExitCode.USAGE_ERROR and "starting with a letter or digit" in flat
    assert asked == [] and tracked.server.requests == []


def test_post_verify_without_a_record_asks_for_nothing(tracked: Tracked) -> None:
    asked = runner_issues(tracked.monkeypatch, {"check_run_id": int(JOB_ID)})
    code, output = tracked.tracked(stage=post_verify(*QUIET))
    assert code == ExitCode.INVALID_INPUT and "Run the plan stage first" in output
    assert asked == [] and tracked.server.requests == []


def test_the_token_request_names_the_project_s_stack_the_environment_the_unit_and_the_stage(tracked: Tracked) -> None:
    code, output = tracked.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    request = tracked.server.requests[0]
    assert (request.method, request.url.path) == ("POST", _TOKENS)
    assert json.loads(request.content) == {
        "stack_id": STACK_ID,
        "environment_key": "production",
        "unit": "root",
        "stage": "plan",
    }


@pytest.mark.parametrize(("opened", "said"), [(True, "opened"), (False, "joined")])
def test_the_stage_says_whether_it_opened_the_run_or_joined_it(tracked: Tracked, opened: bool, said: str) -> None:
    tracked.opened = opened
    code, output = tracked.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    assert f"This stage {said} run {RUN_ID} on the server." in output


def test_an_answer_for_another_stack_is_refused(tracked: Tracked) -> None:
    tracked.terms["run_settings"]["stack_id"] = "1" * 8 + STACK_ID[8:]
    code, output = tracked.tracked()
    assert code == ExitCode.INTEGRITY_FAILED and "a different run or stage from the one the CLI asked for" in output
    assert [request.url.path for request in tracked.server.requests] == [_TOKENS]


def test_a_refused_token_request_stops_the_stage_with_7_and_never_falls_back(tracked: Tracked) -> None:
    tracked.server.routes[("POST", _TOKENS)] = lambda request: json_response(401, {"detail": "refused"})
    code, _ = tracked.tracked()
    assert code == ExitCode.RECORD_NOT_SAVED
    assert [request.url.path for request in tracked.server.requests] == [_TOKENS]
    assert not (tracked.tmp_path / "out").exists()


def test_the_run_token_is_never_handed_on(tracked: Tracked) -> None:
    tracked.accept_uploads()
    code, output = tracked.tracked("--upload")
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    assert RUN_TOKEN_VALUE not in output
    assert all(
        RUN_TOKEN_VALUE.encode() not in path.read_bytes() for path in tracked.tmp_path.rglob("*") if path.is_file()
    )


def test_a_working_tree_at_another_commit_than_the_verified_job_is_refused(tracked: Tracked) -> None:
    tracked.serve_terms(_terms("d" * 40))
    code, output = tracked.tracked()
    assert code == ExitCode.SOURCE_NOT_IDENTIFIED and "verified a job on" in output


def test_an_answer_for_another_environment_than_the_one_given_is_refused(tracked: Tracked) -> None:
    code, output = tracked.run("--environment", "staging")
    assert code == ExitCode.INTEGRITY_FAILED and "a different run or stage from the one the CLI asked for" in output
    assert [request.url.path for request in tracked.server.requests] == [_TOKENS]


def test_a_bundle_other_than_the_pinned_one_is_refused(tracked: Tracked) -> None:
    tracked.serve(signed(sources=[a.source for a in DESCRIPTOR.assertions[:3]]).model_dump(mode="json", by_alias=True))
    code, output = tracked.tracked()
    assert code == ExitCode.INTEGRITY_FAILED and "the run settings name" in output
    assert not (tracked.tmp_path / "out" / "units" / "root" / "car.json").exists()


def test_the_run_settings_enforcement_mode_is_the_record_s_enforcement_mode(tracked: Tracked) -> None:
    advisory = _terms(
        _head(tracked.project),
        policy={"digest": "sha256:" + "5" * 64, "enforcement_mode": "advisory", "is_production": True},
    )
    tracked.serve_terms(advisory)
    code, _ = tracked.tracked()
    run = json.loads((tracked.tmp_path / "out" / "run.json").read_bytes())
    assert run["units"]["root"]["stages"]["plan"]["enforcement_mode"] == "advisory"
    # No evaluator ran, so the verdict is a gap, which no enforcement mode waives.
    assert code == ExitCode.COVERAGE_GAP


def test_the_plan_stage_keeps_the_exceptions_the_server_served_and_takes_its_time(tracked: Tracked) -> None:
    """The server serves the run's exceptions with the plan stage's token, even when there are none."""
    code, output = tracked.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    plan = tracked.record().stages[Stage.PLAN]
    assert plan.served_exceptions is not None and plan.served_exceptions.excepted_failures == []
    assert plan.served_exceptions.copy_path == "units/root/plan/served-exceptions.json"
    assert (tracked.tmp_path / "out" / plan.served_exceptions.copy_path).is_file()
    assert (plan.reference_time.value, plan.reference_time.source) == (tracked.terms["server_time"], "server")


def test_a_plan_stage_answer_that_serves_no_exceptions_document_stops_the_stage(tracked: Tracked) -> None:
    tracked.server.routes[("POST", _TOKENS)] = lambda request: json_response(
        200, tracked.credentials() | {"served_exceptions": None}
    )
    code, output = tracked.tracked()
    assert code == ExitCode.EVALUATOR_ERROR and "holds no exceptions document" in output, output


def test_record_verify_refuses_a_record_whose_kept_served_exceptions_were_changed(tracked: Tracked) -> None:
    tracked.tracked()
    unit = tracked.tmp_path / "out" / "units" / "root"
    copy = unit / "plan" / "served-exceptions.json"
    copy.write_bytes(copy.read_bytes().replace(b'"exceptions":[]', b'"exceptions": []'))
    tracked.monkeypatch.setattr(sys, "argv", ["iltero", "record", "verify", str(unit)])
    code = cli._run()
    output = tracked.capsys.readouterr()
    assert code == ExitCode.INTEGRITY_FAILED, output.out + output.err


def test_car_verify_accepts_the_tracked_record(tracked: Tracked) -> None:
    tracked.tracked()
    tracked.monkeypatch.setattr(
        sys, "argv", ["iltero", "record", "verify", str(tracked.tmp_path / "out" / "units" / "root")]
    )
    code = cli._run()
    output = tracked.capsys.readouterr()
    assert code == ExitCode.OK, output.out + output.err
    assert "NOT IN THE RECORD" in output.out + output.err


POST_DEPLOY = (
    "--stage",
    "post_deploy",
    "--plan",
    str(APPLY / "create.plan.json"),
    "--apply-log",
    str(APPLY / "create.apply.ndjson"),
    "--state",
    str(APPLY / "create.state.json"),
)


# Run settings for an environment that is not production, where a run may go from plan to post-deploy.
NOT_PRODUCTION: dict[str, Any] = {
    "policy": {"digest": "sha256:" + "5" * 64, "enforcement_mode": "enforcing", "is_production": False}
}
# Run settings outside production whose environment's policy leaves out the approval stage, so the run goes from the
# plan stage straight to post-deploy.
APPROVAL_LEFT_OUT_BY_POLICY: dict[str, Any] = {
    **NOT_PRODUCTION,
    "expected_stages": ["plan", "post_deploy", "post_verify"],
}


def _planned(tracked: Tracked, **pins: Any) -> None:
    """The tracked plan stage, over the plan the post-deploy fixtures applied, then the post-deploy terms.

    The run is not for production unless ``pins`` say so. A run that expects its pre-deploy stage needs it before
    post-deploy, so a test that goes straight to post-deploy passes ``APPROVAL_LEFT_OUT_BY_POLICY``.
    """
    pins = NOT_PRODUCTION | pins
    tracked.serve_terms(_terms(_head(tracked.project), **pins))
    code, output = tracked.tracked(stage=("--stage", "plan", "--plan", str(APPLY / "create.plan.json")))
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    tracked.serve_terms(_terms(_head(tracked.project), stage="post_deploy", **pins))


def test_the_project_s_configuration_is_read_before_the_identity_token_is_spent(tracked: Tracked) -> None:
    code, output = tracked.tracked("--config", str(tracked.tmp_path / "missing.yml"))
    assert code in (ExitCode.USAGE_ERROR, ExitCode.INVALID_INPUT), output
    assert tracked.server.requests == []


def test_a_tracked_plan_stage_without_an_upload_exits_2_and_asks_the_server_nothing(tracked: Tracked) -> None:
    code, output = tracked.tracked(upload=False)
    assert code == ExitCode.USAGE_ERROR and "Add --upload" in output
    assert tracked.server.requests == []
    assert not (tracked.tmp_path / "out").exists()
