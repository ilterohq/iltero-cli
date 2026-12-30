"""A project's own exceptions: read and checked, kept as given, and named beside a result its source suppressed."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.iac.run.local_exceptions import ExceptionMatcher, keep_exceptions, project_exceptions
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.stage import StageFiles
from iltero.core.exceptions import InvalidInputError

ASSERTION = "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"
DB = {"scheme": "terraform_address", "scope": {"unit": "root"}, "value": "aws_db_instance.payments"}
SUBJECT = {"kind": "resource", "key": "sha256:" + "1" * 64, "identities": [DB]}
AT = "2026-11-15T10:00:00.000Z"


def _grant(grant_id: str, **changes: Any) -> dict[str, Any]:
    grant: dict[str, Any] = {
        "id": grant_id,
        "status": "approved",
        "scope": {"assertion": {"id": ASSERTION}, "environment": "production", "resources": [DB]},
        "valid_from": "2026-11-01T00:00:00Z",
        "expires_at": "2026-12-01T00:00:00Z",
        "approved_by": {"provider": "github", "id": "42"},
        "reason": "The database is encrypted by a key the plan cannot show.",
    }
    return {**grant, **changes}


def _file(tmp_path: Path, *grants: dict[str, Any], name: str = "exceptions.json") -> Path:
    document = {
        "apiVersion": "iltero.com/v1",
        "kind": "LocalExceptions",
        "metadata": {"name": "payments"},
        "spec": {"exceptions": list(grants)},
    }
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _matcher(tmp_path: Path, *grants: dict[str, Any], environment: str | None = "production") -> ExceptionMatcher:
    return ExceptionMatcher(
        project_exceptions(_file(tmp_path, *grants), policy_from_config(None), tmp_path),
        environment,
        AT,
        "terraform_address",
    )


def test_an_exception_for_the_assertion_the_resource_and_the_environment_is_named(tmp_path: Path) -> None:
    matcher = _matcher(tmp_path, _grant("ex-1"))
    found = matcher.exception_for(ASSERTION, SUBJECT)
    assert found is not None and found.id == "ex-1"
    assert found.file_digest == digest((tmp_path / "exceptions.json").read_bytes())


def test_two_exceptions_that_cover_one_result_at_the_same_time_are_refused(tmp_path: Path) -> None:
    """Which exception a result rests on is never a choice, so the contract refuses a file that would make it one."""
    with pytest.raises(InvalidInputError, match="no two exceptions cover the same assertion, environment and resource"):
        project_exceptions(_file(tmp_path, _grant("ex-b"), _grant("ex-a")), policy_from_config(None), tmp_path)


@pytest.mark.parametrize(
    ("changes", "why"),
    [
        ({"valid_from": "2026-11-16T00:00:00Z"}, "it is not in force yet"),
        ({"expires_at": "2026-11-14T00:00:00Z", "valid_from": "2026-11-01T00:00:00Z"}, "it has expired"),
        (
            {"scope": {"assertion": {"id": ASSERTION}, "environment": "staging", "resources": [DB]}},
            "it is for another environment",
        ),
    ],
    ids=["not yet valid", "expired", "another environment"],
)
def test_an_exception_not_in_force_here_and_now_is_not_named(
    tmp_path: Path, changes: dict[str, Any], why: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """The result stays not evaluated, and the CLI says why no exception covers it."""
    assert _matcher(tmp_path, _grant("ex-1", **changes)).exception_for(ASSERTION, SUBJECT) is None
    assert why in " ".join(capsys.readouterr().err.split())


def test_between_two_exceptions_the_next_one_is_not_in_force_yet(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    earlier = _grant("ex-1", valid_from="2026-11-01T00:00:00Z", expires_at="2026-11-10T00:00:00Z")
    later = _grant("ex-2", valid_from="2026-11-20T00:00:00Z", expires_at="2026-12-01T00:00:00Z")
    assert _matcher(tmp_path, earlier, later).exception_for(ASSERTION, SUBJECT) is None
    assert "it is not in force yet" in " ".join(capsys.readouterr().err.split())


def test_an_exception_for_another_assertion_or_resource_is_not_named_and_not_warned_about(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """No exception is about such a result, so there is nothing to explain."""
    other_db = {**DB, "value": "aws_db_instance.reports"}
    matcher = _matcher(tmp_path, _grant("ex-1"))
    assert matcher.exception_for("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", SUBJECT) is None
    assert matcher.exception_for(ASSERTION, {**SUBJECT, "identities": [other_db]}) is None
    assert capsys.readouterr().err == ""


def test_a_run_with_no_environment_names_no_exception_and_says_why(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _matcher(tmp_path, _grant("ex-1"), environment=None).exception_for(ASSERTION, SUBJECT) is None
    assert "this run names no environment" in " ".join(capsys.readouterr().err.split())


def test_a_file_the_contract_refuses_is_an_input_error(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="This is not an exceptions file the CLI can apply"):
        project_exceptions(_file(tmp_path, {**_grant("ex-1"), "status": "pending"}), policy_from_config(None), tmp_path)


def test_a_file_that_is_neither_json_nor_yaml_is_an_input_error(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="exceptions file is JSON or YAML"):
        project_exceptions(_file(tmp_path, _grant("ex-1"), name="exceptions.txt"), policy_from_config(None), tmp_path)


def test_the_stage_keeps_the_file_as_given_and_its_line_names_the_file(tmp_path: Path) -> None:
    exceptions = project_exceptions(_file(tmp_path, _grant("ex-1")), policy_from_config(None), tmp_path)
    files = StageFiles(OutLayout(tmp_path / "out", "root"), Stage.PLAN, AT)
    kept = keep_exceptions(files, exceptions)
    entry, used = kept.entry, kept.used
    assert entry.ref_id == "plan/local-exceptions.json"
    assert (used.file_path, used.digest, used.copy_path) == ("exceptions.json", exceptions.file_digest, entry.path)
    assert (tmp_path / "out" / entry.path).read_bytes() == exceptions.data
    assert entry.digest == exceptions.file_digest
    assert entry.source == {"name": "exceptions.json", "digest": exceptions.file_digest}


def test_no_warning_is_printed_when_a_later_exception_covers_the_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    staging = _grant("ex-1", scope={"assertion": {"id": ASSERTION}, "environment": "staging", "resources": [DB]})
    found = _matcher(tmp_path, staging, _grant("ex-2")).exception_for(ASSERTION, SUBJECT)
    assert found is not None and found.id == "ex-2"
    assert capsys.readouterr().err == ""


def test_an_exception_not_in_force_is_warned_about_once(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Two scanners can report the same suppressed check on one resource. The warning is printed once."""
    matcher = _matcher(tmp_path, _grant("ex-1", valid_from="2026-11-16T00:00:00Z"))
    for _ in range(2):
        assert matcher.exception_for(ASSERTION, SUBJECT) is None
    assert capsys.readouterr().err.count("not in this run") == 1


def test_a_resource_written_with_no_unit_is_refused(tmp_path: Path) -> None:
    """One exceptions file serves every unit of a project, so each resource it names says which unit it is in."""
    written = {"scheme": "terraform_address", "scope": None, "value": "aws_db_instance.payments"}
    grant = _grant("ex-1", scope={"assertion": {"id": ASSERTION}, "environment": "production", "resources": [written]})
    with pytest.raises(InvalidInputError, match="scoped by its unit"):
        project_exceptions(_file(tmp_path, grant), policy_from_config(None), tmp_path)


def test_a_file_outside_the_project_folder_is_refused(tmp_path: Path) -> None:
    """The record names the file by its path in the project, so it must be there."""
    project = tmp_path / "project"
    project.mkdir()
    with pytest.raises(InvalidInputError, match="outside the project folder"):
        project_exceptions(_file(tmp_path, _grant("ex-1")), policy_from_config(None), project)


def test_a_file_in_a_folder_of_the_project_is_named_by_its_path_there(tmp_path: Path) -> None:
    folder = tmp_path / "policy"
    folder.mkdir()
    exceptions = project_exceptions(_file(folder, _grant("ex-1")), policy_from_config(None), tmp_path)
    assert exceptions.file_path == "policy/exceptions.json"


def test_a_file_whose_text_the_redaction_policy_would_hide_is_refused(tmp_path: Path) -> None:
    """The record keeps the file byte for byte, comments included, so a secret in it is never kept."""
    path = tmp_path / "exceptions.yaml"
    document = json.loads(_file(tmp_path, _grant("ex-1")).read_text(encoding="utf-8"))
    text = "# temporary key AKIAIOSFODNN7EXAMPLE until rotation\n" + json.dumps(document)
    path.write_text(text, encoding="utf-8")
    with pytest.raises(InvalidInputError, match="The redaction policy would hide a value"):
        project_exceptions(path, policy_from_config(None), tmp_path)


def test_a_json_file_that_holds_yaml_is_refused(tmp_path: Path) -> None:
    """Its copy is registered as JSON, so it must be JSON."""
    path = tmp_path / "exceptions.json"
    path.write_text("apiVersion: iltero.com/v1\nkind: LocalExceptions\n", encoding="utf-8")
    with pytest.raises(InvalidInputError, match="This is not an exceptions file the CLI can apply"):
        project_exceptions(path, policy_from_config(None), tmp_path)


def test_a_resource_written_for_one_unit_does_not_cover_the_same_address_in_another(tmp_path: Path) -> None:
    """One exceptions file serves every unit of a project, so a unit it names is held to."""
    other_unit = {**DB, "scope": {"unit": "network"}}
    grant = _grant(
        "ex-1", scope={"assertion": {"id": ASSERTION}, "environment": "production", "resources": [other_unit]}
    )
    assert _matcher(tmp_path, grant).exception_for(ASSERTION, SUBJECT) is None


def test_a_json_file_with_a_key_given_twice_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "exceptions.json"
    text = _file(tmp_path, _grant("ex-1")).read_text(encoding="utf-8")
    path.write_text(text.replace('"kind": "LocalExceptions"', '"kind": "LocalExceptions", "kind": "LocalExceptions"'))
    with pytest.raises(InvalidInputError, match="This is not an exceptions file the CLI can apply"):
        project_exceptions(path, policy_from_config(None), tmp_path)


def test_a_file_whose_name_a_record_cannot_hold_is_refused(tmp_path: Path) -> None:
    """A colon names a drive or a stream on Windows, so a record cannot name a file by such a path."""
    with pytest.raises(InvalidInputError, match="A record cannot name the exceptions file by this path"):
        project_exceptions(_file(tmp_path, _grant("ex-1"), name="ex:prod.json"), policy_from_config(None), tmp_path)


def test_a_file_given_through_a_link_is_named_by_the_file_it_leads_to(tmp_path: Path) -> None:
    """The record and its list of kept files both name the file the link leads to."""
    real = _file(tmp_path, _grant("ex-1"), name="real.json")
    link = tmp_path / "exceptions.json"
    link.symlink_to(real)
    exceptions = project_exceptions(link, policy_from_config(None), tmp_path)
    files = StageFiles(OutLayout(tmp_path / "out", "root"), Stage.PLAN, AT)
    kept = keep_exceptions(files, exceptions)
    assert kept.used.file_path == "real.json"
    assert kept.entry.source == {"name": "real.json", "digest": exceptions.file_digest}
