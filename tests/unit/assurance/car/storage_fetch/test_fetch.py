"""Fetching each file: what matches is written, everything else is reported, and every file is tried."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from iltero.assurance.car.storage_fetch import fetch as fetch_module
from iltero.assurance.car.storage_fetch import wanted as wanted_module
from iltero.assurance.car.storage_fetch.destination import Destination
from iltero.assurance.car.storage_fetch.expected import Expected
from iltero.assurance.car.storage_fetch.fetch import (
    FileResult,
    Latest,
    Outcome,
    VersionSeen,
    exit_code_of,
    fetch,
    readable_size,
)
from iltero.assurance.car.storage_fetch.wanted import WantedFile
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.storage_fetch.readers import MemoryReader, digest_of, wanted

GOOD = b"the right bytes"
BAD = b"the wrong bytes"


def _fetch(tmp_path: Path, reader: MemoryReader, *files: WantedFile) -> list[FileResult]:
    return fetch(reader, files, Destination.create(tmp_path / "out"))


def _written(tmp_path: Path) -> list[str]:
    out = tmp_path / "out"
    return sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())


def test_a_matching_file_is_written_at_its_key(tmp_path: Path) -> None:
    file = wanted(GOOD)
    [result] = _fetch(tmp_path, MemoryReader({file.key: GOOD}), file)
    assert (result.outcome, result.version_id, result.latest) == (Outcome.FETCHED, "latest", None)
    assert (tmp_path / "out" / file.key).read_bytes() == GOOD
    assert exit_code_of([result]) == ExitCode.OK


@pytest.mark.parametrize("held", [BAD, GOOD[:-1], b""])
def test_a_digest_or_size_mismatch_leaves_no_file(tmp_path: Path, held: bytes) -> None:
    file = wanted(GOOD)
    [result] = _fetch(tmp_path, MemoryReader({file.key: held}), file)
    assert result.outcome == Outcome.DIFFERS
    assert result.latest == Latest.DIFFERS
    assert result.latest_version == VersionSeen("latest", digest_of(held), len(held), False)
    assert (result.version_id, result.reason) == (None, None)
    assert _written(tmp_path) == []
    assert exit_code_of([result]) == ExitCode.INTEGRITY_FAILED


def test_a_right_digest_with_another_named_size_differs(tmp_path: Path) -> None:
    file = wanted(GOOD, sizes=(len(GOOD) + 5,))
    [result] = _fetch(tmp_path, MemoryReader({file.key: GOOD}), file)
    assert result.outcome == Outcome.DIFFERS
    assert result.reason == "the bytes have the named digest, and their size is not the size the input names"


def test_two_named_sizes_for_one_digest_leave_it_to_the_digest(tmp_path: Path) -> None:
    file = wanted(GOOD, sizes=(len(GOOD), len(GOOD) + 5))
    [result] = _fetch(tmp_path, MemoryReader({file.key: GOOD}), file)
    assert result.outcome == Outcome.FETCHED


def test_a_body_over_its_cap_is_too_large_and_not_written(tmp_path: Path) -> None:
    file = wanted(GOOD)
    [result] = _fetch(tmp_path, MemoryReader({file.key: GOOD + b"x" * 100}), file)
    assert (result.outcome, result.latest_version) == (Outcome.TOO_LARGE, VersionSeen("latest", None, None, True))
    assert _written(tmp_path) == []
    assert exit_code_of([result]) == ExitCode.INTEGRITY_FAILED


def test_every_file_is_tried_and_a_mismatch_outranks_a_missing_file(tmp_path: Path) -> None:
    missing = wanted(b"one", "units/root/a")
    denied = wanted(b"two", "units/root/b")
    differs = wanted(b"three", "units/root/c")
    fine = wanted(GOOD, "units/root/d")
    reader = MemoryReader({differs.key: b"THREE", fine.key: GOOD}, failures={denied.key: "AccessDenied"})
    results = _fetch(tmp_path, reader, missing, denied, differs, fine)
    assert [r.outcome for r in results] == [Outcome.MISSING, Outcome.NOT_READ, Outcome.DIFFERS, Outcome.FETCHED]
    assert results[1].reason == "AccessDenied"
    assert exit_code_of(results) == ExitCode.INTEGRITY_FAILED
    assert exit_code_of(results[:2]) == ExitCode.RECORD_NOT_SAVED
    assert exit_code_of(results[:1]) == ExitCode.COVERAGE_GAP
    assert exit_code_of([]) == ExitCode.OK
    assert reader.listed == [differs.key]


def test_an_older_version_that_matches_is_fetched_and_the_latest_reported(tmp_path: Path) -> None:
    file = wanted(GOOD)
    older = {file.key: [("latest", BAD), ("v2", b"short"), ("v1", GOOD)]}
    reader = MemoryReader({file.key: BAD}, older)
    [result] = _fetch(tmp_path, reader, file)
    assert (result.outcome, result.version_id, result.latest) == (Outcome.FETCHED, "v1", Latest.DIFFERS)
    # The latest was read already, and a version of another size is not read.
    assert reader.read_versions == ["v1"]


def test_no_version_is_read_when_the_latest_matches(tmp_path: Path) -> None:
    file = wanted(GOOD)
    reader = MemoryReader({file.key: GOOD})
    _fetch(tmp_path, reader, file)
    assert reader.listed == []


def test_a_deleted_latest_with_a_matching_version_is_fetched(tmp_path: Path) -> None:
    file = wanted(GOOD)
    [result] = _fetch(tmp_path, MemoryReader(older={file.key: [("v1", GOOD)]}, deleted=frozenset({file.key})), file)
    assert (result.outcome, result.latest) == (Outcome.FETCHED, Latest.DELETED)


@pytest.mark.parametrize(("older", "outcome"), [([], Outcome.MISSING), ([("v1", BAD)], Outcome.DIFFERS)])
def test_a_deleted_latest_with_no_matching_version(
    tmp_path: Path, older: list[tuple[str, bytes]], outcome: Outcome
) -> None:
    file = wanted(GOOD)
    reader = MemoryReader(older={file.key: older}, deleted=frozenset({file.key}))
    [result] = _fetch(tmp_path, reader, file)
    assert result.outcome == outcome


def test_a_denied_listing_after_a_deletion_is_not_read_never_missing(tmp_path: Path) -> None:
    file = wanted(GOOD)
    reader = MemoryReader(deleted=frozenset({file.key}), listing_failure="AccessDenied")
    [result] = _fetch(tmp_path, reader, file)
    assert (result.outcome, result.reason) == (Outcome.NOT_READ, "the versions could not be listed: AccessDenied")
    assert exit_code_of([result]) == ExitCode.RECORD_NOT_SAVED


def test_a_denied_listing_after_a_differing_latest_is_still_differs_with_the_reason(tmp_path: Path) -> None:
    file = wanted(GOOD)
    [result] = _fetch(tmp_path, MemoryReader({file.key: BAD}, listing_failure="AccessDenied"), file)
    assert (result.outcome, result.reason) == (Outcome.DIFFERS, "the versions could not be listed: AccessDenied")


def test_a_version_that_cannot_be_read_is_named(tmp_path: Path) -> None:
    file = wanted(GOOD)
    reader = MemoryReader({file.key: BAD}, {file.key: [("v1", GOOD)]}, version_failures=frozenset({"v1"}))
    [result] = _fetch(tmp_path, reader, file)
    assert (result.outcome, result.reason) == (Outcome.DIFFERS, "a version could not be read: AccessDenied")


def test_versions_that_were_not_looked_at_are_reported(tmp_path: Path) -> None:
    file = wanted(GOOD)
    [result] = _fetch(tmp_path, MemoryReader({file.key: BAD}, more=True), file)
    assert result.reason == "there are more versions than the CLI looks at"


def test_a_file_that_cannot_be_written_is_reported_and_the_rest_are_tried(tmp_path: Path) -> None:
    first = wanted(GOOD, "units/root/a")
    second = wanted(BAD, "units/root/b")
    destination = Destination.create(tmp_path / "out")
    # A file is already there: the CLI replaces nothing.
    destination.write(first.key, b"there before")
    results = fetch(MemoryReader({first.key: GOOD, second.key: BAD}), [first, second], destination)
    assert [r.outcome for r in results] == [Outcome.NOT_WRITTEN, Outcome.FETCHED]
    assert (tmp_path / "out" / first.key).read_bytes() == b"there before"
    assert exit_code_of(results) == ExitCode.RECORD_NOT_SAVED


def test_at_the_byte_limit_nothing_more_is_read_and_the_earlier_outcomes_are_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fetch_module, "MAX_GIVEN_FILES_BYTES", len(GOOD) + 1)
    differs = wanted(b"three", "units/root/a")
    first = wanted(GOOD, "units/root/b")
    over = wanted(BAD, "units/root/c")
    never_read = wanted(b"four", "units/root/d")
    reader = MemoryReader({differs.key: b"THREE", first.key: GOOD, over.key: BAD, never_read.key: b"four"})
    results = _fetch(tmp_path, reader, differs, first, over, never_read)
    expected = [Outcome.DIFFERS, Outcome.FETCHED, Outcome.LIMIT_REACHED, Outcome.LIMIT_REACHED]
    assert [r.outcome for r in results] == expected
    assert never_read.key not in reader.asked
    assert _written(tmp_path) == [first.key]
    for result in results[2:]:
        assert result.reason == "The files come to more than 16 bytes. Fetch one record at a time with --record."
    # Exit 5 ranks above the file that differs.
    assert exit_code_of(results) == ExitCode.INVALID_INPUT


def test_an_older_version_that_is_fetched_keeps_what_the_latest_is(tmp_path: Path) -> None:
    file = wanted(GOOD)
    reader = MemoryReader({file.key: BAD}, {file.key: [("v1", GOOD)]})
    [result] = _fetch(tmp_path, reader, file)
    assert (result.version_id, result.latest_version) == ("v1", VersionSeen("latest", digest_of(BAD), len(BAD), False))


def test_an_older_version_behind_a_latest_over_its_cap_says_so(tmp_path: Path) -> None:
    file = wanted(GOOD)
    reader = MemoryReader({file.key: GOOD + b"xx"}, {file.key: [("v1", GOOD)]})
    [result] = _fetch(tmp_path, reader, file)
    assert (result.outcome, result.latest) == (Outcome.FETCHED, Latest.DIFFERS)
    assert result.latest_version == VersionSeen("latest", None, None, True)


def test_a_file_that_cannot_be_written_keeps_what_the_latest_is(tmp_path: Path) -> None:
    file = wanted(GOOD)
    destination = Destination.create(tmp_path / "out")
    destination.write(file.key, b"there before")
    [result] = fetch(MemoryReader({file.key: BAD}, {file.key: [("v1", GOOD)]}), [file], destination)
    assert (result.outcome, result.version_id, result.latest) == (Outcome.NOT_WRITTEN, "v1", Latest.DIFFERS)
    assert result.latest_version is not None and result.latest_version.digest == digest_of(BAD)


@pytest.mark.parametrize("held", [BAD, b"short"], ids=["read in the search", "another size"])
def test_differs_after_a_deletion_names_a_rejected_version(tmp_path: Path, held: bytes) -> None:
    file = wanted(GOOD)
    reader = MemoryReader(older={file.key: [("v1", held)]}, deleted=frozenset({file.key}))
    [result] = _fetch(tmp_path, reader, file)
    assert (result.outcome, result.latest) == (Outcome.DIFFERS, Latest.DELETED)
    assert result.rejected_version == VersionSeen("v1", digest_of(held), len(held), False)


def _unsized(monkeypatch: pytest.MonkeyPatch, *why: Expected) -> WantedFile:
    """A file with no named size, expected for ``why``, whose cap is 4 bytes."""
    monkeypatch.setattr(wanted_module, "MAX_MEMBER_BYTES", 4)
    return replace(wanted(b"one", sizes=()), expected_as=frozenset(why))


_SENT = [Expected.REFUSED_UPLOAD, Expected.UPLOAD_OVER_BUDGET, Expected.DOCUMENT_NEVER_ACCEPTED]
_READ = [
    Expected.ACCEPTED_RECORD,
    Expected.CONFLICTING_UPLOAD,
    Expected.REFUSED_RECORD,
    Expected.RECORD_NOT_CHECKED,
    Expected.GIVEN_RECORD,
]


@pytest.mark.parametrize("why", [[each] for each in _SENT] + [_SENT])
def test_over_the_cap_a_file_only_ever_sent_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, why: list[Expected]
) -> None:
    file = _unsized(monkeypatch, *why)
    [result] = _fetch(tmp_path, MemoryReader({file.key: b"x" * 9}), file)
    assert (result.outcome, result.latest) == (Outcome.NOT_READ, None)
    assert result.latest_version == VersionSeen("latest", None, None, True)
    assert result.reason == "the latest version is larger than the CLI reads for one file, so it was not compared"
    assert exit_code_of([result]) == ExitCode.RECORD_NOT_SAVED


@pytest.mark.parametrize("why", [[each] for each in _READ] + [[Expected.REFUSED_UPLOAD, Expected.ACCEPTED_RECORD]])
def test_over_the_cap_a_file_read_as_a_record_is_too_large(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, why: list[Expected]
) -> None:
    file = _unsized(monkeypatch, *why)
    [result] = _fetch(tmp_path, MemoryReader({file.key: b"x" * 9}), file)
    assert (result.outcome, result.latest) == (Outcome.TOO_LARGE, Latest.DIFFERS)
    assert exit_code_of([result]) == ExitCode.INTEGRITY_FAILED


@pytest.mark.parametrize(
    ("why", "outcome"), [(_SENT, Outcome.NOT_READ), (_READ, Outcome.DIFFERS)], ids=["only sent", "read as a record"]
)
def test_over_the_cap_after_a_deletion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, why: list[Expected], outcome: Outcome
) -> None:
    file = _unsized(monkeypatch, *why)
    reader = MemoryReader(older={file.key: [("v1", b"x" * 9)]}, deleted=frozenset({file.key}))
    [result] = _fetch(tmp_path, reader, file)
    assert (result.outcome, result.latest) == (outcome, Latest.DELETED)
    assert reader.read_versions == []
    if outcome == Outcome.DIFFERS:
        assert result.rejected_version == VersionSeen("v1", None, None, True)


@pytest.mark.parametrize(("why", "outcome"), [(_SENT, Outcome.NOT_READ), (_READ, Outcome.TOO_LARGE)])
def test_over_the_cap_keeps_why_the_version_search_was_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, why: list[Expected], outcome: Outcome
) -> None:
    file = _unsized(monkeypatch, *why)
    [result] = _fetch(tmp_path, MemoryReader({file.key: b"x" * 9}, listing_failure="SlowDown"), file)
    assert result.outcome == outcome
    assert result.reason is not None and result.reason.endswith("the versions could not be listed: SlowDown")


@pytest.mark.parametrize(
    ("why", "note"),
    [
        ({Expected.REFUSED_UPLOAD}, True),
        ({Expected.UPLOAD_OVER_BUDGET, Expected.DOCUMENT_NEVER_ACCEPTED}, True),
        ({Expected.REFUSED_UPLOAD, Expected.ACCEPTED_RECORD}, False),
        ({Expected.REFUSED_RECORD}, False),
    ],
)
def test_a_missing_file_only_ever_sent_says_nothing_shows_it_was_stored(
    tmp_path: Path, why: set[Expected], note: bool
) -> None:
    file = replace(wanted(GOOD), expected_as=frozenset(why))
    [result] = _fetch(tmp_path, MemoryReader(), file)
    assert (result.outcome, result.reason) == (
        Outcome.MISSING,
        "nothing shows that this file was ever stored" if note else None,
    )
    assert exit_code_of([result]) == ExitCode.COVERAGE_GAP


@pytest.mark.parametrize(
    ("count", "said"),
    [
        (1, "1 byte"),
        (16, "16 bytes"),
        (3 * 2**20, "3.0 MiB (3145728 bytes)"),
        (2239997344, "2.1 GiB (2239997344 bytes)"),
    ],
)
def test_a_size_is_said_in_readable_units_and_bytes(count: int, said: str) -> None:
    assert readable_size(count) == said
