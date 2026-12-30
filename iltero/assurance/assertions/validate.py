"""Rules that hold across a set of assertions, not inside one document.

The shared contract validates each document on its own. What it cannot see
is the set: two files must not claim the same assertion id, because a
bundle carries one version of an id and evidence cites the id.

It cannot see where a file came from either. Ids that start with ``ILT.``
name the starter assertions Iltero ships in ``iltero-schemas``. A project's
own file may not use one, so a project rule is never mistaken for a shipped
one.
"""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.assertions import SHIPPED_DOCUMENTS
from iltero_schemas.models.common.assertion_id import ILTERO_NAMESPACE

from iltero.assurance.assertions.built_in import STAGE_OF, shipped_check_digest
from iltero.assurance.assertions.loader import LoadedAssertion, LoadResult, Problem

# The key a problem with an assertion's id is reported under.
ID_KEY = "metadata.id"


def in_iltero_namespace(assertion_id: str) -> bool:
    """True when ``assertion_id``'s namespace is Iltero's, or one that reads like it, such as ``ILTX``."""
    return assertion_id.split(".")[0].startswith(ILTERO_NAMESPACE)


def is_shipped(loaded: LoadedAssertion) -> bool:
    """True when ``loaded`` is an assertion the installed iltero-schemas ships.

    A starter is one read from where the package keeps them. A built-in check is known by its content: any unchanged
    copy of it is the shipped check, wherever it was read from.
    """
    if loaded.assertion.id in STAGE_OF:
        return loaded.document_digest == shipped_check_digest(loaded.assertion.id)
    shipped = SHIPPED_DOCUMENTS.get(loaded.assertion.id)
    return isinstance(shipped, Path) and loaded.file.resolve() == shipped.resolve()


def _reserved_id_problem(loaded: LoadedAssertion) -> Problem | None:
    """Why a file may not use its ``ILT.`` id, or None when it may."""
    assertion_id = loaded.assertion.id
    if not in_iltero_namespace(assertion_id) or is_shipped(loaded):
        return None
    if assertion_id in STAGE_OF:
        return Problem(loaded.file, ID_KEY, f"{assertion_id} is built in and cannot be changed.")
    return Problem(
        loaded.file,
        ID_KEY,
        f"The ID {assertion_id} is in the namespace {ILTERO_NAMESPACE}, or one that starts like it. Only the "
        "assertions that Iltero ships may use it. Give your own assertions your organization's namespace. "
        "To check the shipped ones, include them in the project's configuration.",
    )


def check_set(result: LoadResult) -> LoadResult:
    """Return ``result`` with the problems of the set as a whole added.

    A project may keep an unchanged copy of any built-in check under its own
    id. A changed copy is reported.
    """
    first_seen: dict[str, Path] = {}
    problems = list(result.problems)
    for loaded in result.assertions:
        assertion_id = loaded.assertion.id
        reserved = _reserved_id_problem(loaded)
        if reserved is not None:
            problems.append(reserved)
        if assertion_id in first_seen:
            problems.append(
                Problem(loaded.file, ID_KEY, f"{assertion_id!r} is also defined in {first_seen[assertion_id]}")
            )
        else:
            first_seen[assertion_id] = loaded.file
    return LoadResult(result.assertions, tuple(problems))
