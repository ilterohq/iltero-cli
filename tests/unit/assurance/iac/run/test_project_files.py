"""A project file a record names: resolved once, inside the project, and by a path a record can hold."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from iltero.assurance.iac.run.project_files import project_file
from iltero.core.exceptions import InvalidInputError


def test_a_file_in_a_folder_of_the_project_is_named_by_its_path_there(tmp_path: Path) -> None:
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "map.json").write_text("{}", encoding="utf-8")
    resolved, named = project_file(tmp_path / "config" / "map.json", tmp_path, "mapping")
    assert named == "config/map.json" and resolved == (tmp_path / "config" / "map.json").resolve()


def test_the_project_folder_itself_is_not_a_file_in_it(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="The mapping is outside the project folder"):
        project_file(tmp_path, tmp_path, "mapping")


@pytest.mark.skipif(os.name == "nt", reason="creating a link needs a privilege on Windows")
def test_a_link_in_the_project_to_a_file_outside_it_is_refused(tmp_path: Path) -> None:
    project, outside = tmp_path / "project", tmp_path / "outside.json"
    project.mkdir()
    outside.write_text("{}", encoding="utf-8")
    (project / "map.json").symlink_to(outside)
    with pytest.raises(InvalidInputError, match="The mapping is outside the project folder"):
        project_file(project / "map.json", project, "mapping")


@pytest.mark.skipif(os.name == "nt", reason="Windows drops trailing dots from a name")
def test_a_path_a_record_cannot_hold_is_refused(tmp_path: Path) -> None:
    (tmp_path / "...").mkdir()
    (tmp_path / "..." / "map.json").write_text("{}", encoding="utf-8")
    with pytest.raises(InvalidInputError, match=r"A record cannot name the mapping by this path: .*Rename it\."):
        project_file(tmp_path / "..." / "map.json", tmp_path, "mapping")
