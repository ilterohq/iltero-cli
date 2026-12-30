"""Where the given folder keeps each cited file: at its own digest and path, and nowhere else."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.unit.assurance.car.audit_package.packages import SAMPLE_RUN, signed_package
from tests.unit.assurance.car.audit_package.test_given_files import CHANGED_PATH, CITED, _check, _given, _hex, _unit


def test_a_file_under_the_right_digest_at_another_path_is_not_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path, omit=(CHANGED_PATH,))
    elsewhere = folder / SAMPLE_RUN / _hex(CITED[CHANGED_PATH]) / "another" / "name.json"
    elsewhere.parent.mkdir(parents=True)
    elsewhere.write_bytes(CITED[CHANGED_PATH])
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    unit = _unit(out)
    assert unit["state"] == "cited_files_not_held"
    assert CHANGED_PATH not in unit["cited_file_sources"]
    assert [path.split(" ")[0] for path in unit["files_not_held"]] == [CHANGED_PATH]


def test_a_file_kept_under_its_digest_alone_is_not_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = tmp_path / "flat"
    (folder / SAMPLE_RUN).mkdir(parents=True)
    for data in CITED.values():
        (folder / SAMPLE_RUN / _hex(data)).write_bytes(data)
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    unit = _unit(out)
    assert unit["state"] == "cited_files_not_held"
    assert unit["cited_file_sources"] == {}
    assert len(unit["files_not_held"]) == len(CITED)
