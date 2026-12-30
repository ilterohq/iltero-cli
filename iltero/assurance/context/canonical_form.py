"""What the CLI says of an evaluation input that has no canonical JSON form."""

from __future__ import annotations

from typing import Final

# Said of an input that cannot be written as canonical JSON. It names no value of the input.
NO_CANONICAL_FORM: Final = (
    "has no canonical JSON form. It holds a number too large or not finite, or a value that is not JSON data"
)
