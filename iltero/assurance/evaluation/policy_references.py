"""Find what a hand-written policy reads from outside its own package.

The evaluator is given one policy file at a time. A read of another package would find nothing there, and a rule
written as "not <that read>" would then pass. A policy may therefore read only its own package and its input. This
module walks the evaluator's own reading of a file (``opa parse --format json``) and names the first read of
``data`` that is not statically inside the policy's own package.
"""

from __future__ import annotations

from typing import Any


def foreign_data_reference(parsed: Any, own_package: tuple[str, ...]) -> str | None:
    """The first read of ``data`` in ``parsed`` outside ``own_package``, as text, or ``None`` when there is none.

    ``own_package`` is the policy's package as ``("data", ...)``. A read is allowed only when it begins with exactly
    those parts. ``data`` alone, a read with a computed key before the package ends, a read of another package and an
    import of another package are all refused. Imports are found because the parse holds them as references.
    """
    pending: list[Any] = [parsed]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(node)
            continue
        if not isinstance(node, dict):
            continue
        terms = node.get("value") if node.get("type") == "ref" else None
        if isinstance(terms, list) and _is_data(terms[:1]) and not _within(terms, own_package):
            return _described(terms)
        pending.extend(node.values())
    return None


def _is_data(first: list[Any]) -> bool:
    return (
        bool(first) and isinstance(first[0], dict) and first[0].get("type") == "var" and first[0].get("value") == "data"
    )


def _within(terms: list[Any], own_package: tuple[str, ...]) -> bool:
    """Whether the read begins with the policy's own package. Only the leading ``data`` is a variable. Every later part
    must be written as fixed text, because a variable of the same name can hold any value."""
    if len(terms) < len(own_package):
        return False
    for term, expected in zip(terms[1:], own_package[1:], strict=False):
        if not isinstance(term, dict) or term.get("type") != "string" or term.get("value") != expected:
            return False
    return True


def _described(terms: list[Any]) -> str:
    text = "data"
    for term in terms[1:]:
        if isinstance(term, dict) and term.get("type") == "string":
            text += f".{term.get('value')}"
        else:
            text += "[...]"
    return text
