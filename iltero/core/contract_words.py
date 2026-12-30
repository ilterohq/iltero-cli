"""The words a document model uses, so a message about a document can name a place without repeating its content.

A problem's location mixes two kinds of words. Some come from the model: a field's name, a fixed value such as a
kind, or the name of one choice among several. Others come from the document itself, such as a key in a map. A
message shows only the first kind, because the second could be any text the document's author chose.
"""

from __future__ import annotations

from collections.abc import Iterator
from enum import Enum
from typing import Any, Final, Literal, get_args, get_origin

from pydantic import BaseModel, Tag

# The words pydantic uses in a location for one branch of a choice between plain types, such as ``int | str``.
_TYPE_LABELS: Final = frozenset(
    {"str", "int", "float", "bool", "bytes", "none", "list", "dict", "date", "datetime", "time", "decimal", "uuid"}
)


def _fixed_values(annotation: Any) -> Iterator[str]:
    """Each text value a type allows by name, at any depth.

    These are a ``Literal``'s values, a text enum's values, and the tag each branch of a choice is known by.
    """
    pending = [annotation]
    while pending:
        item = pending.pop()
        if isinstance(item, Tag):
            yield item.tag
        elif isinstance(item, type) and issubclass(item, Enum):
            yield from (member.value for member in item if isinstance(member.value, str))
        elif get_origin(item) is Literal:
            yield from (value for value in get_args(item) if isinstance(value, str))
        else:
            pending.extend(get_args(item))


def contract_words() -> frozenset[str]:
    """Every word a loaded document model uses: field names and aliases, fixed values, and model names.

    The models are read when this is called, so a model loaded later is included. It runs only when a message about
    a refused document is written.
    """
    words = set(_TYPE_LABELS)
    seen: set[type[BaseModel]] = set()
    pending = list(BaseModel.__subclasses__())
    while pending:
        model = pending.pop()
        if model in seen:
            continue
        seen.add(model)
        pending.extend(model.__subclasses__())
        words.add(model.__name__)
        for name, field in model.model_fields.items():
            words.add(name)
            if isinstance(field.alias, str):
                words.add(field.alias)
            words.update(_fixed_values(field.annotation))
    return frozenset(words)
