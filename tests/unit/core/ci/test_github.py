"""GitHub Actions as a CI provider: detection, run id, the ref of each event, the pull request and step output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from iltero.core.ci import CiRef, github
from iltero.core.ci.github import GitHubActions
from iltero.core.ci.protocol import CiOutputUnsetError
from iltero.core.exceptions import InvalidInputError, SourceNotIdentifiedError

GITHUB = GitHubActions()


def _ref(event: str | None = None, ref: str | None = None, base: str | None = None) -> CiRef | None:
    environ = {"GITHUB_EVENT_NAME": event, "GITHUB_REF": ref, "GITHUB_BASE_REF": base}
    return GITHUB.ref({name: value for name, value in environ.items() if value is not None})


class TestDetection:
    def test_the_marker_variable_means_github_actions(self) -> None:
        assert GITHUB.detected({"GITHUB_ACTIONS": "true"}) is True

    @pytest.mark.parametrize("environ", [{}, {"GITHUB_ACTIONS": ""}, {"CI": "true"}])
    def test_without_the_marker_it_is_not_github_actions(self, environ: dict[str, str]) -> None:
        assert GITHUB.detected(environ) is False

    def test_the_recorded_name_is_github_actions(self) -> None:
        assert GITHUB.name == "github_actions"

    def test_the_format_value_is_github_actions(self) -> None:
        assert GITHUB.cli_format == "github-actions"

    def test_run_id_is_the_workflow_run(self) -> None:
        assert GITHUB.run_id({"GITHUB_RUN_ID": "12345"}) == "12345"

    @pytest.mark.parametrize("environ", [{}, {"GITHUB_RUN_ID": ""}])
    def test_a_missing_run_id_is_none(self, environ: dict[str, str]) -> None:
        assert GITHUB.run_id(environ) is None


class TestRef:
    @pytest.mark.parametrize("event", ["pull_request", "pull_request_target"])
    def test_pull_request_uses_base_ref_not_head(self, event: str) -> None:
        assert _ref(event, "refs/pull/7/merge", "main") == CiRef("main", "pull_request_base", bare_type="branch")

    @pytest.mark.parametrize("base", ["", None])
    def test_pull_request_without_base_ref_is_undeterminable(self, base: str | None) -> None:
        assert _ref("pull_request", "x", base) is None

    @pytest.mark.parametrize("event", ["push", "release", "workflow_dispatch"])
    def test_a_triggering_event_uses_its_ref(self, event: str) -> None:
        assert _ref(event, "refs/tags/v2") == CiRef("refs/tags/v2", event, bare_type=None)

    @pytest.mark.parametrize("ref", ["", None])
    def test_a_push_without_a_ref_is_undeterminable(self, ref: str | None) -> None:
        assert _ref("push", ref) is None

    @pytest.mark.parametrize("event", ["", None])
    def test_default_event_is_push(self, event: str | None) -> None:
        assert _ref(event, "refs/heads/dev") == CiRef("refs/heads/dev", "push", bare_type=None)

    @pytest.mark.parametrize("event", ["schedule", "merge_group", "issue_comment"])
    def test_other_events_are_undeterminable(self, event: str) -> None:
        assert _ref(event, "refs/heads/x") is None


class TestWriteOutput:
    def test_appends_name_and_value_to_the_output_file(self, tmp_path: Path) -> None:
        output = tmp_path / "out.txt"
        output.write_text("other=1\n", encoding="utf-8")
        GITHUB.write_output({"GITHUB_OUTPUT": str(output)}, "environment", "prod")
        assert output.read_text(encoding="utf-8") == "other=1\nenvironment=prod\n"

    @pytest.mark.parametrize("environ", [{}, {"GITHUB_OUTPUT": ""}])
    def test_without_the_output_variable_it_says_the_variable_is_not_set(self, environ: dict[str, str]) -> None:
        with pytest.raises(CiOutputUnsetError) as raised:
            GITHUB.write_output(environ, "environment", "prod")
        assert raised.value.message == "$GITHUB_OUTPUT is not set."

    @pytest.mark.parametrize(
        ("name", "value"),
        [("environment", "prod\nother=1"), ("environment", "prod\r"), ("env\nother", "prod"), ("env\r", "prod")],
    )
    def test_a_line_break_in_the_name_or_value_is_refused(self, tmp_path: Path, name: str, value: str) -> None:
        output = tmp_path / "out.txt"
        with pytest.raises(InvalidInputError, match="line break"):
            GITHUB.write_output({"GITHUB_OUTPUT": str(output)}, name, value)
        assert not output.exists()


class TestMask:
    def test_prints_the_command_that_hides_the_value(self, capsys: pytest.CaptureFixture[str]) -> None:
        GITHUB.mask("hide-this-value")
        assert capsys.readouterr().out == "::add-mask::hide-this-value\n"

    def test_the_value_is_escaped_as_the_runner_reads_it(self, capsys: pytest.CaptureFixture[str]) -> None:
        """The runner turns these back into the characters, so it hides exactly the value given."""
        GITHUB.mask("a%0Ab\nc\rd")
        assert capsys.readouterr().out == "::add-mask::a%250Ab%0Ac%0Dd\n"


class TestCheckOutput:
    def test_passes_when_the_output_variable_is_set(self, tmp_path: Path) -> None:
        GITHUB.check_output({"GITHUB_OUTPUT": str(tmp_path / "out")})

    def test_refuses_when_the_output_variable_is_not_set(self) -> None:
        with pytest.raises(CiOutputUnsetError):
            GITHUB.check_output({})


class TestAttempt:
    @pytest.mark.parametrize(("value", "attempt"), [("1", 1), ("3", 3), ("", None), ("x", None), ("²", None)])
    def test_the_attempt_is_the_run_attempt_number(self, value: str, attempt: int | None) -> None:
        assert GITHUB.attempt({"GITHUB_RUN_ATTEMPT": value}) == attempt

    def test_without_the_variable_the_attempt_is_unknown(self) -> None:
        assert GITHUB.attempt({}) is None


def _event(tmp_path: Path, event: Any) -> dict[str, str]:
    path = tmp_path / "event.json"
    path.write_text(json.dumps(event), encoding="utf-8")
    return {"GITHUB_EVENT_PATH": str(path)}


class TestRepository:
    def test_the_repository_is_the_one_the_workflow_runs_in(self) -> None:
        assert GITHUB.repository({"GITHUB_REPOSITORY": "acme/infra"}) == "acme/infra"

    @pytest.mark.parametrize("environ", [{}, {"GITHUB_REPOSITORY": ""}])
    def test_without_the_variable_the_repository_is_not_named(self, environ: dict[str, str]) -> None:
        assert GITHUB.repository(environ) is None


class TestPullRequest:
    def test_a_pull_request_event_names_its_number(self, tmp_path: Path) -> None:
        assert GITHUB.pull_request(_event(tmp_path, {"number": 7, "pull_request": {"number": 7}})) == "7"

    def test_a_comment_on_a_pull_request_names_the_pull_request(self, tmp_path: Path) -> None:
        event = {"issue": {"number": 9, "pull_request": {"url": "https://api.example.test/pulls/9"}}}
        assert GITHUB.pull_request(_event(tmp_path, event)) == "9"

    @pytest.mark.parametrize("event", [{"ref": "refs/heads/main"}, {"issue": {"number": 3}}, {"pull_request": None}])
    def test_an_event_about_no_pull_request_names_none(self, tmp_path: Path, event: dict[str, Any]) -> None:
        assert GITHUB.pull_request(_event(tmp_path, event)) is None

    @pytest.mark.parametrize("number", [0, "7", True, None, 1.5])
    def test_a_pull_request_without_a_usable_number_is_an_attribution_error(self, tmp_path: Path, number: Any) -> None:
        with pytest.raises(SourceNotIdentifiedError, match="does not give its number"):
            GITHUB.pull_request(_event(tmp_path, {"pull_request": {"number": number}}))

    @pytest.mark.parametrize("part", ["workflow_run", "check_run", "check_suite"])
    def test_a_workflow_run_or_check_names_the_one_pull_request_it_lists(self, tmp_path: Path, part: str) -> None:
        event = {part: {"pull_requests": [{"number": 12}]}}
        assert GITHUB.pull_request(_event(tmp_path, event)) == "12"
        assert GITHUB.pull_request(_event(tmp_path, {part: {"pull_requests": []}})) is None

    def test_a_check_that_lists_several_pull_requests_is_an_attribution_error(self, tmp_path: Path) -> None:
        event = {"check_suite": {"pull_requests": [{"number": 1}, {"number": 2}]}}
        with pytest.raises(SourceNotIdentifiedError, match="lists several pull requests"):
            GITHUB.pull_request(_event(tmp_path, event))

    @pytest.mark.parametrize(
        "event",
        [{"pull_request": "x"}, {"issue": {"number": "9", "pull_request": {}}}, {"issue": {"pull_request": {}}}],
    )
    def test_a_pull_request_part_that_is_not_one_is_an_attribution_error(
        self, tmp_path: Path, event: dict[str, Any]
    ) -> None:
        with pytest.raises(SourceNotIdentifiedError, match="does not give its number"):
            GITHUB.pull_request(_event(tmp_path, event))

    def test_without_the_event_file_it_cannot_tell(self) -> None:
        with pytest.raises(SourceNotIdentifiedError, match="cannot tell whether this is a pull request"):
            GITHUB.pull_request({})

    def test_an_event_file_that_is_not_an_event_is_an_attribution_error(self, tmp_path: Path) -> None:
        with pytest.raises(SourceNotIdentifiedError, match="does not hold an event"):
            GITHUB.pull_request(_event(tmp_path, [1]))
        (tmp_path / "event.json").write_text("{", encoding="utf-8")
        with pytest.raises(SourceNotIdentifiedError, match="is not JSON the CLI accepts"):
            GITHUB.pull_request({"GITHUB_EVENT_PATH": str(tmp_path / "event.json")})

    def test_an_event_file_past_its_cap_is_not_read(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(github, "MAX_EVENT_BYTES", 4)
        with pytest.raises(SourceNotIdentifiedError, match="cannot read"):
            GITHUB.pull_request(_event(tmp_path, {"pull_request": {"number": 7}}))


@pytest.mark.parametrize(
    ("event", "started"),
    [("pull_request", True), ("pull_request_target", True), ("push", False), ("workflow_run", False), (None, False)],
)
def test_only_a_pull_request_event_started_the_job_by_a_pull_request(event: str | None, started: bool) -> None:
    environ = {} if event is None else {"GITHUB_EVENT_NAME": event}
    assert GITHUB.started_by_pull_request(environ) is started
