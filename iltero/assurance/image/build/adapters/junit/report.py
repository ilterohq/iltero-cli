"""Reading a JUnit XML test report: how many test cases it lists, and how each ended.

The CLI counts the ``<testcase>`` elements rather than trusting the totals a
``<testsuite>`` states, because runners fill those differently. A test case
ends in one way only: an error, else a failure, else skipped, else it passed.

The reader also gathers every name, attribute and piece of text, so the CLI
can check that the redaction policy would hide nothing in the report it keeps.

The parser refuses a document type declaration. A test report needs none,
and refusing it stops any entity a file could declare from being expanded.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Final, Literal
from xml.parsers import expat

from iltero_schemas.models.image.build_reports import TestCounts

from iltero.assurance.image.build.report_of_tests import TestReading
from iltero.core.exceptions import InvalidInputError

_TEST_CASE: Final = "testcase"
# The child elements that say how a test case ended, from the one that decides first.
_ENDINGS: Final = ("error", "failure", "skipped")
# The root elements of a JUnit report: one suite, or a list of suites.
_ROOTS: Final = frozenset({"testsuites", "testsuite"})
# Deeper than any test report nests: suites, a case, its outcome and its output.
MAX_DEPTH: Final = 32
# More elements than a report of a very large test run holds, so the text gathered for the check stays bounded.
MAX_ELEMENTS: Final = 2_000_000


class _RefusedDeclarationError(Exception):
    """A declaration a test report never needs."""


class _TooLargeError(Exception):
    """A report nested deeper, or with more elements, than a test report ever needs."""


class _Reader:
    """Counts the test cases while the parser walks the document, and gathers its text for the redaction check.

    It keeps one open test case at a time. The text is gathered flat, one entry per element in document order:
    ``{"element": name, "attributes": ..., "text": ...}``. An element that pairs a ``name`` with a ``value``, as a
    ``<property>`` does, also lists the pair as ``{name: value}``, so a rule about a name reads its value. Comments
    and processing instructions are gathered too, because the report is kept with them. A report nested deeper, or
    with more elements, than a test report ever needs is refused.
    """

    def __init__(self) -> None:
        self.root: str | None = None
        self.tests = 0
        self.ended = dict.fromkeys(_ENDINGS, 0)
        # How the open test case ended so far, and how deep it is; ``None`` outside a test case.
        self.case: set[str] | None = None
        self.case_depth = 0
        self.depth = 0
        self.elements = 0
        # The text pieces of each open element, outermost first.
        self.open: list[tuple[dict[str, Any], list[str]]] = []
        self.content: list[dict[str, Any]] = []

    def start(self, name: str, attributes: dict[str, str]) -> None:
        self.depth += 1
        self.elements += 1
        if self.depth > MAX_DEPTH or self.elements > MAX_ELEMENTS:
            raise _TooLargeError
        if self.root is None:
            self.root = name
        if name == _TEST_CASE and self.case is None:
            self.case, self.case_depth = set(), self.depth
        elif self.case is not None and self.depth == self.case_depth + 1 and name in _ENDINGS:
            self.case.add(name)
        entry: dict[str, Any] = {"element": name, "attributes": dict(attributes), "text": ""}
        if isinstance(attributes.get("name"), str) and "value" in attributes:
            entry["named_value"] = {attributes["name"]: attributes["value"]}
        self.content.append(entry)
        self.open.append((entry, []))

    def text(self, data: str) -> None:
        if self.open:
            self.open[-1][1].append(data)

    def comment(self, data: str) -> None:
        self.content.append({"comment": data})

    def instruction(self, target: str, data: str) -> None:
        self.content.append({"processing_instruction": f"{target} {data}"})

    def end(self, name: str) -> None:
        entry, pieces = self.open.pop()
        entry["text"] = "".join(pieces)
        if name == _TEST_CASE and self.case is not None and self.depth == self.case_depth:
            self.tests += 1
            ending = next((ending for ending in _ENDINGS if ending in self.case), None)
            if ending is not None:
                self.ended[ending] += 1
            self.case = None
        self.depth -= 1


def _refuse(*_arguments: object) -> None:
    raise _RefusedDeclarationError


class JUnit:
    """JUnit XML, as a ``TestReportFormat``."""

    name: Literal["junit"] = "junit"
    display_name: str = "JUnit XML"
    media_type: str = "application/xml"

    def read_report(self, data: bytes, path: Path) -> TestReading:
        """How many test cases ``data`` lists and how they ended. Refuse a file that is not a JUnit report."""
        reader = _Reader()
        parser = expat.ParserCreate()
        parser.StartElementHandler = reader.start
        parser.EndElementHandler = reader.end
        parser.CharacterDataHandler = reader.text
        parser.CommentHandler = reader.comment
        parser.ProcessingInstructionHandler = reader.instruction
        parser.StartDoctypeDeclHandler = _refuse
        parser.EntityDeclHandler = _refuse
        try:
            parser.Parse(data, True)
        except _RefusedDeclarationError:
            raise InvalidInputError(f"{path}: A test report must not declare a document type or entities.") from None
        except _TooLargeError:
            raise InvalidInputError(
                f"{path}: A test report can nest at most {MAX_DEPTH} elements deep and hold at most {MAX_ELEMENTS} "
                "elements."
            ) from None
        except expat.ExpatError as exc:
            raise InvalidInputError(f"{path}: This is not well-formed XML ({expat.ErrorString(exc.code)}).") from None
        if reader.root not in _ROOTS:
            raise InvalidInputError(
                f"{path}: This is not a JUnit report. Its root element is not testsuites or testsuite."
            )
        counts = TestCounts(
            tests=reader.tests,
            failures=reader.ended["failure"],
            errors=reader.ended["error"],
            skipped=reader.ended["skipped"],
        )
        return TestReading(counts, reader.content)
