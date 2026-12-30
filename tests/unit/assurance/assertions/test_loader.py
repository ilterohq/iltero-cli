from __future__ import annotations

import os
from pathlib import Path

import pytest
from iltero_schemas.ast.document import MAX_DOCUMENT_BYTES
from iltero_schemas.vectors import VECTORS

from iltero.assurance.assertions.loader import (
    FILE_KEY,
    MAX_DEPTH,
    MAX_FILES,
    LoadedAssertion,
    expand,
    load_assertions,
    load_bytes,
    load_file,
)
from iltero.core.exceptions import InvalidInputError
from tests.conftest import shipped_file

INVALID = Path(str(VECTORS.joinpath("assertions_invalid")))
VALID_TEXT = (shipped_file("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml")).read_text(encoding="utf-8")


def _write(directory: Path, name: str, text: str = VALID_TEXT) -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_a_valid_file_loads_with_both_digests(tmp_path: Path) -> None:
    loaded = load_file(_write(tmp_path, "a.yaml"))
    assert isinstance(loaded, LoadedAssertion)
    assert loaded.assertion.id == "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
    expected = (VECTORS / "compiler" / "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.digest").read_text(encoding="utf-8").strip()
    assert loaded.source_digest == expected
    assert loaded.document_digest.startswith("sha256:") and loaded.document_digest != loaded.source_digest


def test_the_document_digest_covers_the_title_and_the_source_digest_does_not(tmp_path: Path) -> None:
    first = load_file(_write(tmp_path, "a.yaml"))
    second = load_file(_write(tmp_path, "b.yaml", VALID_TEXT.replace("not publicly accessible", "private")))
    assert isinstance(first, LoadedAssertion) and isinstance(second, LoadedAssertion)
    assert first.source_digest == second.source_digest
    assert first.document_digest != second.document_digest


def test_every_problem_in_a_file_is_reported_with_its_key(tmp_path: Path) -> None:
    text = VALID_TEXT.replace("equal: false", "equal: false\n    less_than: 3").replace(
        'version: "1.0.0"', "version: '1'"
    )
    problems = load_file(_write(tmp_path, "a.yaml", text))
    assert isinstance(problems, list)
    assert [(p.key, p.file) for p in problems] == [("metadata.version", tmp_path / "a.yaml")]
    text = VALID_TEXT.replace("equal: false", "equal: false\n    less_than: 3")
    problems = load_file(_write(tmp_path, "b.yaml", text))
    assert isinstance(problems, list) and problems[0].key == "spec.assert"


def test_a_document_that_is_not_plain_yaml_is_one_problem(tmp_path: Path) -> None:
    problems = load_file(_write(tmp_path, "a.yaml", "- not\n- a mapping\n"))
    assert isinstance(problems, list) and problems[0].key == "document"


@pytest.mark.parametrize("name", sorted(p.name for p in INVALID.glob("*.yaml")))
def test_each_invalid_vector_is_rejected(name: str) -> None:
    assert isinstance(load_file(INVALID / name), list)


def test_directories_are_searched_recursively_in_sorted_order(tmp_path: Path) -> None:
    b = _write(tmp_path, "b.yaml")
    a = _write(tmp_path, "sub/a.yml")
    _write(tmp_path, "sub/notes.txt", "ignored")
    assert expand([tmp_path]) == ([b, a], [])


def test_a_file_named_twice_is_loaded_once(tmp_path: Path) -> None:
    a = _write(tmp_path, "a.yaml")
    assert expand([a, tmp_path, a]) == ([a], [])


def test_a_missing_path_is_an_input_error(tmp_path: Path) -> None:
    # The operating system words the reason: "No such file" on POSIX, "cannot find the file" on Windows.
    with pytest.raises(InvalidInputError, match="No such file|cannot find the file"):
        expand([tmp_path / "missing.yaml"])


@pytest.mark.skipif(os.name == "nt", reason="symlinks need a privilege on Windows")
def test_a_link_given_as_a_path_is_refused_and_a_linked_entry_is_a_problem(tmp_path: Path) -> None:
    target = _write(tmp_path / "real", "a.yaml")
    link = tmp_path / "link.yaml"
    link.symlink_to(target)
    with pytest.raises(InvalidInputError, match="is a link"):
        expand([link])
    (tmp_path / "dir").mkdir()
    _write(tmp_path / "dir", "ok.yaml")
    (tmp_path / "dir" / "entry.yaml").symlink_to(target)
    (tmp_path / "dir" / "python").symlink_to(target)  # a link that is not an assertion file is ignored
    files, problems = expand([tmp_path / "dir"])
    assert files == [tmp_path / "dir" / "ok.yaml"]
    assert [(p.file.name, p.key) for p in problems] == [("entry.yaml", FILE_KEY)]


@pytest.mark.skipif(os.name == "nt", reason="named pipes are POSIX")
def test_a_named_pipe_with_an_assertion_suffix_is_a_problem_not_a_hang(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe.yaml")
    files, problems = expand([tmp_path])
    assert files == [] and problems[0].message == "is not a regular file"
    with pytest.raises(InvalidInputError, match="not a file or a folder"):
        expand([tmp_path / "pipe.yaml"])


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="permission bits")
def test_an_unreadable_directory_is_an_input_error(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        with pytest.raises(InvalidInputError, match="cannot list this folder"):
            expand([tmp_path])
    finally:
        locked.chmod(0o700)


def test_directory_depth_and_file_count_are_bounded(tmp_path: Path) -> None:
    deep = tmp_path.joinpath(*(["d"] * (MAX_DEPTH + 1)))
    _write(deep, "a.yaml")
    with pytest.raises(InvalidInputError, match="nested more than"):
        expand([tmp_path])
    many = tmp_path / "many"
    for i in range(MAX_FILES + 1):
        _write(many, f"{i}.yaml")
    with pytest.raises(InvalidInputError, match=f"more than {MAX_FILES}"):
        expand([many])


def test_oversized_and_non_utf8_files_are_problems_on_the_file(tmp_path: Path) -> None:
    big = tmp_path / "big.yaml"
    big.write_bytes(b"a: " + b"x" * MAX_DOCUMENT_BYTES)
    problems = load_file(big)
    assert isinstance(problems, list) and problems[0].key == FILE_KEY and "larger than" in problems[0].message
    bad = tmp_path / "bad.yaml"
    bad.write_bytes(b"title: \xff\xfe\n")
    problems = load_file(bad)
    assert isinstance(problems, list) and "not UTF-8" in problems[0].message


def test_a_file_that_cannot_be_read_does_not_hide_the_other_problems(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_bytes(b"title: \xff\n")
    _write(tmp_path, "list.yaml", "- not a mapping\n")
    result = load_assertions([tmp_path])
    assert [p.file.name for p in result.problems] == ["bad.yaml", "list.yaml"]


def test_a_syntax_error_reports_the_line_never_the_text(tmp_path: Path) -> None:
    hidden = "value-that-must-not-be-echoed"
    problems = load_file(_write(tmp_path, "a.yaml", f'token: "{hidden}" [\n'))
    assert isinstance(problems, list) and hidden not in problems[0].message and "line 1" in problems[0].message


def test_a_loaded_assertion_keeps_its_title(tmp_path: Path) -> None:
    loaded = load_file(_write(tmp_path, "a.yaml"))
    assert isinstance(loaded, LoadedAssertion) and loaded.title == "An RDS instance is not publicly accessible"


def test_load_assertions_collects_problems_and_assertions_across_files(tmp_path: Path) -> None:
    _write(tmp_path, "ok.yaml")
    _write(tmp_path, "bad.yaml", VALID_TEXT.replace("stage: plan", "stage: runtime\n  type: process"))
    result = load_assertions([tmp_path])
    assert [a.assertion.id for a in result.assertions] == ["ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"]
    assert [p.file.name for p in result.problems] == ["bad.yaml"]
    assert not result.ok


def test_a_document_read_as_bytes_that_is_not_utf8_is_a_problem() -> None:
    """A record's stored assertion is parsed from its bytes; bytes that are not UTF-8 are a problem, never a crash."""
    problems = load_bytes(Path("a.yaml"), b"metadata:\n  title: \xff\n")
    assert isinstance(problems, list) and "not UTF-8" in problems[0].message


def test_the_suggested_action_is_read_and_left_none_when_absent() -> None:
    text = (shipped_file("ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS.yaml")).read_text(encoding="utf-8")
    with_one = load_bytes(Path("a.yaml"), text.encode())
    assert isinstance(with_one, LoadedAssertion)
    assert with_one.remediation == "Set backup_retention_period to 7 or more."
    without = "\n".join(line for line in text.splitlines() if "remediation:" not in line) + "\n"
    loaded = load_bytes(Path("a.yaml"), without.encode())
    assert isinstance(loaded, LoadedAssertion) and loaded.remediation is None


def test_a_suggested_action_written_as_null_is_a_problem() -> None:
    """The contract says leave the key out; a null would give one meaning two digests."""
    text = (shipped_file("ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS.yaml")).read_text(encoding="utf-8")
    nulled = "\n".join("  remediation: null" if "remediation:" in line else line for line in text.splitlines()) + "\n"
    assert isinstance(load_bytes(Path("a.yaml"), nulled.encode()), list)
