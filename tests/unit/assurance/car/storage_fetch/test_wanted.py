"""The limits and name rules every file must pass before anything is read."""

from __future__ import annotations

from dataclasses import replace

import pytest
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS

from iltero.assurance.car.record_package import MAX_MEMBER_BYTES
from iltero.assurance.car.storage_fetch import wanted as wanted_module
from iltero.assurance.car.storage_fetch.expected import Expected
from iltero.assurance.car.storage_fetch.wanted import checked, wanted_file
from iltero.core.exceptions import InvalidInputError
from tests.unit.assurance.car.storage_fetch.readers import RUN, digest_of, wanted

DIGEST = digest_of(b"x")


def test_a_cited_file_and_a_record_have_the_store_s_keys() -> None:
    hex_digest = DIGEST.removeprefix("sha256:")
    assert wanted_file(RUN, DIGEST, "units/root/plan/a", [1], ()).key == f"{RUN}/{hex_digest}/units/root/plan/a"
    assert wanted_file(RUN, DIGEST, "car.json", (), ()).key == f"{RUN}/{hex_digest}/car.json"


def test_each_file_is_capped_by_what_names_it() -> None:
    assert wanted_file(RUN, DIGEST, "units/root/a", [3, 9], ()).cap == 9
    assert wanted_file(RUN, DIGEST, "units/root/a", (), ()).cap == MAX_MEMBER_BYTES
    assert wanted_file(RUN, DIGEST, "car.json", (), ()).cap == RECORD_LIMITS.max_bytes


@pytest.mark.parametrize(
    ("run_id", "digest", "path", "sizes"),
    [
        ("../escape", DIGEST, "units/root/a", ()),
        (RUN, "sha256:zz", "units/root/a", ()),
        (RUN, DIGEST, "../a", ()),
        (RUN, DIGEST, "/etc/a", ()),
        (RUN, DIGEST, "units/root/CON", ()),
        (RUN, DIGEST, "units/root/a.", ()),
        (RUN, DIGEST, "units/root/a", (MAX_MEMBER_BYTES + 1,)),
        (RUN, DIGEST, "car.json", (RECORD_LIMITS.max_bytes + 1,)),
    ],
)
def test_a_name_or_size_the_cli_refuses(run_id: str, digest: str, path: str, sizes: tuple[int, ...]) -> None:
    with pytest.raises(InvalidInputError):
        wanted_file(run_id, digest, path, sizes, ())


def test_one_key_named_twice_is_fetched_once() -> None:
    file = wanted(b"x")
    assert checked([file, file]) == (file,)


def test_one_key_expected_twice_keeps_both_reasons() -> None:
    file = wanted(b"x")
    other = replace(file, expected_as=frozenset({Expected.ACCEPTED_RECORD}))
    [both] = checked([file, other])
    assert both.expected_as == {Expected.CITED_FILE, Expected.ACCEPTED_RECORD}


@pytest.mark.parametrize("limit", ["MAX_GIVEN_FILES", "MAX_GIVEN_FILES_BYTES"])
def test_the_count_and_the_named_bytes_are_capped(monkeypatch: pytest.MonkeyPatch, limit: str) -> None:
    monkeypatch.setattr(wanted_module, limit, 1)
    with pytest.raises(InvalidInputError, match="more than 1") as refused:
        checked([wanted(b"one", "units/root/a"), wanted(b"two", "units/root/b")])
    assert ("Files that a package already holds count too." in str(refused.value)) is (limit == "MAX_GIVEN_FILES_BYTES")


@pytest.mark.parametrize(
    ("first", "second"),
    [("units/root/a", "units/root/A"), ("units/root/a", "units/root/a/b"), ("units/root/d/a", "units/root/D/b")],
)
def test_names_a_file_system_would_mix_up_are_refused(first: str, second: str) -> None:
    with pytest.raises(InvalidInputError):
        checked([wanted(b"x", first), wanted(b"x", second)])
