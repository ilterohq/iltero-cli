"""The assertions a stage loaded that its activity does not evaluate, as the stage record lists them."""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.change_types import IAC_CHANGE, IMAGE_BUILD

from iltero.assurance.assertions.loader import LoadedAssertion, load_assertions
from iltero.assurance.assertions.outside_the_activity import excluded_assertions
from tests.conftest import shipped_file

AT_LEAST_ONE_RAN = "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN"
BUILD_COMMIT = "ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT"
NOT_PUBLIC = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"


def _loaded(*ids: str) -> list[LoadedAssertion]:
    paths: list[Path] = [shipped_file(f"{each}.yaml") for each in ids]
    return list(load_assertions(paths).assertions)


def test_the_list_is_sorted_by_id_whatever_order_the_assertions_were_loaded_in() -> None:
    loaded = _loaded(AT_LEAST_ONE_RAN, NOT_PUBLIC, BUILD_COMMIT)
    assert [each.id for each in excluded_assertions(IAC_CHANGE, loaded)] == sorted([AT_LEAST_ONE_RAN, BUILD_COMMIT])
    assert [each.id for each in excluded_assertions(IAC_CHANGE, reversed(loaded))] == sorted(
        [AT_LEAST_ONE_RAN, BUILD_COMMIT]
    )


def test_each_entry_names_the_version_and_the_digest_of_the_document_that_was_loaded() -> None:
    (loaded,) = _loaded(AT_LEAST_ONE_RAN)
    (entry,) = excluded_assertions(IAC_CHANGE, [loaded])
    assert (entry.id, entry.version, entry.digest) == (
        AT_LEAST_ONE_RAN,
        loaded.assertion.version,
        loaded.document_digest,
    )


def test_every_entry_gives_the_reason_outside_the_activity() -> None:
    entries = excluded_assertions(IAC_CHANGE, _loaded(AT_LEAST_ONE_RAN, BUILD_COMMIT))
    assert {each.reason for each in entries} == {"outside_the_activity"}


def test_an_assertion_the_activity_evaluates_is_not_listed() -> None:
    assert excluded_assertions(IAC_CHANGE, _loaded(NOT_PUBLIC)) == []
    assert [each.id for each in excluded_assertions(IMAGE_BUILD, _loaded(NOT_PUBLIC))] == [NOT_PUBLIC]


def test_nothing_loaded_lists_nothing() -> None:
    assert excluded_assertions(IAC_CHANGE, []) == []
