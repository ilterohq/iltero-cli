"""Without a link to a server, nothing that needs one can run."""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.config.link import link_of, refuse_server_use, require_link, warn_of_a_missing_link
from iltero.config.load import LoadedConfig, load
from iltero.core.exceptions import UsageError
from tests.conftest import LINKED_STACK_ID, PLATFORM_SECTION, PROJECT_CONFIG


def _config(root: Path, *, linked: bool) -> LoadedConfig:
    (root / ".iltero").mkdir(parents=True)
    text = PROJECT_CONFIG + (PLATFORM_SECTION if linked else "")
    (root / ".iltero" / "config.yml").write_text(text, encoding="utf-8")
    return load(root)


def test_a_project_with_a_platform_section_is_linked(tmp_path: Path) -> None:
    link = link_of(_config(tmp_path, linked=True))
    assert link is not None and link.stack_id == LINKED_STACK_ID
    assert link_of(_config(tmp_path / "other", linked=False)) is None
    assert link_of(None) is None


@pytest.mark.parametrize("linked", [False, None], ids=["no platform section", "no configuration"])
def test_what_needs_a_server_is_refused_without_a_link_and_says_why(tmp_path: Path, linked: bool | None) -> None:
    config = None if linked is None else _config(tmp_path, linked=linked)
    why = "No .iltero/config.yml was found" if config is None else "has no platform section"
    with pytest.raises(UsageError, match=f"--upload requires a server. .*{why}"):
        refuse_server_use(config, {"the pre-deploy stage": False, "--upload": True})
    with pytest.raises(UsageError, match=f"Closing a run requires a server. .*{why}"):
        require_link(config, "closing a run")


@pytest.mark.parametrize("linked", [False, None], ids=["no platform section", "no configuration"])
def test_the_refusal_says_how_to_link_the_project(tmp_path: Path, linked: bool | None) -> None:
    config = None if linked is None else _config(tmp_path, linked=linked)
    how = "Run iltero init, then add a platform section" if config is None else "Add a platform section with api_url"
    with pytest.raises(UsageError, match=how):
        require_link(config, "closing a run")


def test_nothing_is_refused_when_nothing_needing_a_server_is_used_or_the_project_is_linked(tmp_path: Path) -> None:
    refuse_server_use(_config(tmp_path, linked=False), {"--upload": False, "the pre-deploy stage": False})
    refuse_server_use(_config(tmp_path / "linked", linked=True), {"--upload": True, "the pre-deploy stage": True})


def test_a_linked_project_gives_its_own_stack(tmp_path: Path) -> None:
    assert require_link(_config(tmp_path, linked=True), "closing a run").stack_id == LINKED_STACK_ID


@pytest.mark.parametrize("linked", [False, None], ids=["no platform section", "no configuration"])
def test_a_job_that_names_a_server_for_a_project_without_a_link_is_warned(
    tmp_path: Path, linked: bool | None, capsys: pytest.CaptureFixture[str]
) -> None:
    config = None if linked is None else _config(tmp_path, linked=linked)
    warn_of_a_missing_link(config, "https://iltero.example.com/v1")
    said = " ".join(capsys.readouterr().err.split())
    how = "Run iltero init, then add a platform section" if config is None else "Add a platform section with api_url"
    assert "ILTERO_API_URL names a server, but this check does not use it." in said and how in said
    assert "iltero.example.com" not in said


def test_no_link_is_missed_when_the_job_names_no_server_or_the_project_is_linked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    warn_of_a_missing_link(_config(tmp_path, linked=False), None)
    warn_of_a_missing_link(_config(tmp_path / "linked", linked=True), "https://iltero.example.com/v1")
    assert capsys.readouterr().err == ""
