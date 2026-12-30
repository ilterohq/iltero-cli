"""The test reports a build is given, read into the entries an evaluation input carries."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.models.image.build_reports import TestCounts

from iltero.assurance.image.build.adapters.junit.report import MAX_DEPTH
from iltero.assurance.image.build.reports import DEFAULT_TEST_REPORT_FORMAT, TEST_REPORT_FORMATS, read_test_report
from iltero.core.exceptions import InvalidInputError
from tests.conftest import IMAGE_FIXTURES
from tests.unit.assurance.image.build.test_build_files import INDEX_IMAGE

JUNIT = TEST_REPORT_FORMATS[DEFAULT_TEST_REPORT_FORMAT]


def _written(tmp_path: Path, name: str, data: str) -> Path:
    path = tmp_path / name
    path.write_text(data, encoding="utf-8")
    return path


def test_every_test_report_format_is_registered_under_its_name() -> None:
    assert all(key == report_format.name for key, report_format in TEST_REPORT_FORMATS.items())


class TestJUnit:
    def test_each_test_case_is_counted_once_by_how_it_ended(self) -> None:
        entry = read_test_report(IMAGE_FIXTURES / "junit-mixed.xml", JUNIT, INDEX_IMAGE).entry
        assert entry.counts == TestCounts(tests=5, failures=2, errors=1, skipped=1)
        assert entry.image_digest == INDEX_IMAGE

    def test_a_report_where_every_test_passed_counts_no_failure(self) -> None:
        entry = read_test_report(IMAGE_FIXTURES / "junit-passing.xml", JUNIT, INDEX_IMAGE).entry
        assert entry.counts == TestCounts(tests=2, failures=0, errors=0, skipped=0)

    def test_a_case_with_an_error_and_a_failure_counts_as_an_error_only(self, tmp_path: Path) -> None:
        both = '<testsuite><testcase name="a"><failure/><error/></testcase></testsuite>'
        counts = read_test_report(_written(tmp_path, "r.xml", both), JUNIT, INDEX_IMAGE).entry.counts
        assert counts == TestCounts(tests=1, failures=0, errors=1, skipped=0)

    def test_a_case_that_failed_and_was_skipped_counts_as_a_failure(self, tmp_path: Path) -> None:
        both = '<testsuite><testcase name="a"><skipped/><failure/></testcase></testsuite>'
        counts = read_test_report(_written(tmp_path, "r.xml", both), JUNIT, INDEX_IMAGE).entry.counts
        assert counts == TestCounts(tests=1, failures=1, errors=0, skipped=0)

    def test_an_ending_deeper_than_a_case_s_own_children_is_not_how_it_ended(self, tmp_path: Path) -> None:
        nested = '<testsuite><testcase name="a"><system-out><failure/></system-out></testcase></testsuite>'
        counts = read_test_report(_written(tmp_path, "r.xml", nested), JUNIT, INDEX_IMAGE).entry.counts
        assert counts == TestCounts(tests=1, failures=0, errors=0, skipped=0)

    def test_a_case_inside_another_case_is_not_counted_again(self, tmp_path: Path) -> None:
        nested = '<testsuite><testcase name="a"><testcase name="b"/></testcase></testsuite>'
        counts = read_test_report(_written(tmp_path, "r.xml", nested), JUNIT, INDEX_IMAGE).entry.counts
        assert counts.tests == 1

    def test_a_report_nested_deeper_than_any_test_report_is_refused(self, tmp_path: Path) -> None:
        deep = "<testsuite>" + "<a>" * MAX_DEPTH + "</a>" * MAX_DEPTH + "</testsuite>"
        with pytest.raises(InvalidInputError, match=f"can nest at most {MAX_DEPTH} elements deep"):
            read_test_report(_written(tmp_path, "r.xml", deep), JUNIT, INDEX_IMAGE)

    def test_a_report_that_declares_a_document_type_is_refused(self, tmp_path: Path) -> None:
        declared = '<?xml version="1.0"?><!DOCTYPE t [<!ENTITY a "x">]><testsuite><testcase name="&a;"/></testsuite>'
        with pytest.raises(InvalidInputError, match="must not declare a document type or entities"):
            read_test_report(_written(tmp_path, "r.xml", declared), JUNIT, INDEX_IMAGE)

    @pytest.mark.parametrize(
        ("data", "match"),
        [("<testsuite><testcase>", "not well-formed XML"), ("<results/>", "not a JUnit report")],
        ids=["broken XML", "another root"],
    )
    def test_a_file_that_is_not_a_junit_report_is_refused(self, tmp_path: Path, data: str, match: str) -> None:
        with pytest.raises(InvalidInputError, match=match):
            read_test_report(_written(tmp_path, "r.xml", data), JUNIT, INDEX_IMAGE)
