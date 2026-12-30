"""What the command says of the cited files given beside an audit package: unused files, counts and notes."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.car.audit_package import unit_checks, unit_readings
from iltero.assurance.car.audit_package.render_given import (
    MOST_UNUSED_LISTED,
    PLACEMENT_NOTE,
    given_files_json,
    render_given_text,
)
from iltero.assurance.car.audit_package.verify import PackageResult
from iltero.assurance.car.report.display import given_files_not_used_count
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.packages import SAMPLE_RUN, signed_package
from tests.unit.assurance.car.audit_package.test_given_files import (
    CHANGED_PATH,
    CITED,
    _check,
    _given,
    _hex,
    _result,
    _unit,
)

FOLDER_LINE = "Cited files given from"


def test_files_given_for_a_run_without_a_run_statement_are_not_called_unused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False, without_statement=True)
    folder = _given(tmp_path)
    distinct = len(CITED)
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    found = json.loads(out)["given_files"]
    assert found["not_used"] == []
    # The record of a run without a statement is read and checked, so the files it cites are read and compared.
    assert (found["compared_count"], found["not_read_count"]) == (distinct, 0)
    _, text, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert "It also skips a file when the check of the record that cites it stopped early." in " ".join(text.split())


def test_files_given_for_a_run_whose_run_statement_is_refused_are_not_called_unused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False, run_statement=b"this is not a run statement")
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path), "--format", "json")
    assert json.loads(out)["runs"][0]["refusal"] is not None
    assert json.loads(out)["given_files"]["not_used"] == []


def test_files_given_for_a_record_whose_comparison_with_the_run_statement_failed_are_not_called_unused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)

    def fail(*args: Any, **kwargs: Any) -> None:
        raise InvalidInputError("the record cannot be compared")

    monkeypatch.setattr(unit_readings, "compare_record", fail)
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path), "--format", "json")
    assert json.loads(out)["runs"][0]["problems"]
    assert json.loads(out)["given_files"]["not_used"] == []


def test_the_run_statement_that_verified_is_the_one_that_adds_its_record_digests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    (run,) = _result(tmp_path, monkeypatch, package, folder).runs
    cited = {(f"sha256:{_hex(data)}", path) for path, data in CITED.items()}
    assert cited < run.store_files


def test_a_given_file_that_differs_is_shown_with_the_digest_and_size_the_record_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path, change=(CHANGED_PATH,))
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    (problem,) = _unit(out)["cited_file_problems"]
    assert problem == {
        "reason": "given_file_differs",
        "path": CHANGED_PATH,
        "digest": f"sha256:{_hex(CITED[CHANGED_PATH])}",
        "size": len(CITED[CHANGED_PATH]),
    }
    _, text, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert (
        f"given beside the package is not the file the record names, which has the digest {problem['digest']} "
        f"and is {problem['size']} bytes."
    ) in " ".join(text.split())
    assert "The record names" not in text


def test_a_package_file_that_differs_is_a_cited_file_problem_with_its_own_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, changed_cited_file=CHANGED_PATH)
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, None, "--format", "json")
    (problem,) = _unit(out)["cited_file_problems"]
    assert (problem["reason"], problem["path"]) == ("cited_file_differs", CHANGED_PATH)


def test_a_record_is_verified_with_the_cited_files_it_was_found_to_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    real = unit_checks.verify_record
    asked: list[bool] = []

    def watching(*args: Any, cited_files_hold: bool, **kwargs: Any) -> Any:
        asked.append(cited_files_hold)
        return real(*args, cited_files_hold=cited_files_hold, **kwargs)

    monkeypatch.setattr(unit_checks, "verify_record", watching)
    _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path))
    assert asked == [True]


def test_names_with_control_and_invisible_characters_are_printed_safely_and_never_change_the_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path, change=(CHANGED_PATH,))
    names = ["bell\x07.txt", "zero\u200bwidth.txt", "escape\x1b[2Jscreen.txt"]
    try:
        for name in names:
            (folder / name).write_bytes(b"x")
    except OSError:
        pytest.skip("this system does not allow such names")
    code, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "\x07" not in out and "\u200b" not in out and "\x1b" not in out
    assert given_files_not_used_count(3) in out
    _, as_json, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    assert sorted(json.loads(as_json)["given_files"]["not_used"]) == sorted(names)


def test_a_name_that_is_not_utf_8_is_printed_as_an_escape_and_is_listed_in_the_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    result = _result(tmp_path, monkeypatch, package, _given(tmp_path))
    odd = replace(result, given_files_not_used=("bad\udcffname",))
    render_given_text(odd)
    printed = capsys.readouterr().out
    assert "bad\\udcffname" in printed
    assert given_files_json(odd) is not None
    assert json.dumps(given_files_json(odd))


def test_twenty_store_shaped_names_are_shown_whole_without_a_remainder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    names = [f"{SAMPLE_RUN}/{number:064x}" for number in range(MOST_UNUSED_LISTED)]
    for name in names:
        (folder / name).write_bytes(b"x")
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert given_files_not_used_count(MOST_UNUSED_LISTED) in out
    assert all(name in out for name in names)
    assert not re.search(r"\band \d+ more\b", out)


def _given_json(out: str) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(out)["given_files"]
    return found


def test_the_given_folder_is_printed_once_with_the_files_given_read_and_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    distinct = len(CITED)
    _, as_json, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    found = _given_json(as_json)
    assert (found["given_count"], found["compared_count"], found["not_read_count"]) == (distinct, distinct, 0)
    _, text, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert text.count(FOLDER_LINE) == 1
    assert f"{distinct} files, {distinct} read to check a record, 0 known by their names and not read" in text


def test_files_the_package_holds_are_known_by_name_and_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path)
    distinct = len(CITED)
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path), "--format", "json")
    found = _given_json(out)
    assert (found["compared_count"], found["not_read_count"]) == (0, distinct)
    assert found["not_used"] == []


def test_each_unit_says_how_many_cited_files_came_from_the_package_and_from_the_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    _, text, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path))
    assert f"Cited files checked: 0 from the package, {len(CITED)} from the given folder." in text


def test_a_unit_that_used_given_files_says_they_must_also_be_put_at_the_paths_the_record_cites(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path, omit=(CHANGED_PATH,))
    _, text, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert PLACEMENT_NOTE in text
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    assert _unit(out)["given_files_placement_note"] == PLACEMENT_NOTE


def test_the_text_of_a_verified_unit_shows_no_command_and_so_no_placement_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    _, text, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert PLACEMENT_NOTE not in text
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    assert _unit(out)["given_files_placement_note"] == PLACEMENT_NOTE


def test_a_unit_that_used_no_given_file_has_no_placement_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path)
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path), "--format", "json")
    assert _unit(out)["given_files_placement_note"] is None
    _, text, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path, name="again"))
    assert PLACEMENT_NOTE not in text


def test_the_result_of_a_package_without_a_given_folder_has_no_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result: PackageResult = _result(tmp_path, monkeypatch, signed_package(tmp_path), None)
    assert given_files_json(result) is None
