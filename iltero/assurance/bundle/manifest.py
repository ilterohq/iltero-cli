"""The ``.manifest`` of an evaluator bundle: what part of the policy tree it owns.

A bundle's roots are path prefixes under ``data``. The evaluator refuses to
load two bundles whose roots overlap, and every module in a bundle must sit
under one of its roots, or the scoping means nothing. A local bundle gets a
synthesized manifest with one root per assertion. Reading and checking a
received bundle's manifest is defined here too, for the step that receives
bundles; the entrypoint a consumer queries is never read from a manifest.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from iltero_schemas.compiler import PACKAGE_PREFIX
from iltero_schemas.models.common.assertion import assert_assertion_id

from iltero.assurance.run.explain import plural
from iltero.core.exceptions import IntegrityError

# The revision recorded for a bundle built on this machine — a label, never an
# identity; a bundle is identified by its kind and digest. A received bundle
# carries its own.
LOCAL_REVISION = "local"
ROOT_PREFIX = PACKAGE_PREFIX.replace(".", "/")
MAX_ROOTS = 4096
MAX_MANIFEST_BYTES = 256 * 1024
MAX_REVISION_CHARS = 128
# The evaluator's ``build`` adds the language version it packed for.
_REGO_VERSION = 1
_MANIFEST_KEYS = frozenset({"revision", "roots", "rego_version"})
_PRINTABLE = re.compile(r"^[\x20-\x7e]+$")


@dataclass(frozen=True)
class Manifest:
    revision: str
    roots: tuple[str, ...]

    def to_bytes(self) -> bytes:
        return (json.dumps({"revision": self.revision, "roots": list(self.roots)}, indent=2) + "\n").encode("utf-8")


def root_of(assertion_id: str) -> str:
    """The bundle root that holds one assertion's module: ``iltero/assertions/<id>``."""
    return f"{ROOT_PREFIX}/{assert_assertion_id(assertion_id)}"


def synthesize(assertion_ids: list[str]) -> Manifest:
    """A manifest for a local bundle: one root per assertion, sorted, each once."""
    return Manifest(LOCAL_REVISION, tuple(sorted({root_of(assertion_id) for assertion_id in assertion_ids})))


def parse(data: bytes) -> Manifest:
    """Read a received bundle's manifest.

    Accepted: ``revision`` (a short printable string), ``roots`` (distinct
    paths of the form ``iltero/assertions/<id>``) and the ``rego_version``
    the evaluator's ``build`` adds. Anything else is refused.
    """
    if len(data) > MAX_MANIFEST_BYTES:
        raise IntegrityError(f"The bundle manifest is larger than {MAX_MANIFEST_BYTES} bytes.")
    try:
        document: Any = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise IntegrityError(f"The bundle manifest is not JSON: {exc}") from exc
    if not isinstance(document, dict) or not {"revision", "roots"} <= set(document) <= _MANIFEST_KEYS:
        raise IntegrityError(
            "The bundle manifest must hold 'revision' and 'roots', and no key the CLI does not expect."
        )
    if document.get("rego_version", _REGO_VERSION) != _REGO_VERSION:
        raise IntegrityError("The bundle manifest names a policy language version that this evaluator does not run.")
    revision, roots = document["revision"], document["roots"]
    if not isinstance(revision, str) or len(revision) > MAX_REVISION_CHARS or not _PRINTABLE.match(revision):
        raise IntegrityError(
            f"The bundle manifest revision must be printable text of at most {MAX_REVISION_CHARS} characters."
        )
    if not isinstance(roots, list) or not roots or len(roots) > MAX_ROOTS or not all(_is_root(r) for r in roots):
        raise IntegrityError("The bundle manifest roots must be a non-empty list of paths under iltero/assertions.")
    if len(set(roots)) != len(roots):
        raise IntegrityError("The bundle manifest names the same root twice.")
    return Manifest(revision, tuple(roots))


def _is_root(value: Any) -> bool:
    """A root is exactly ``iltero/assertions/<id>``."""
    if not isinstance(value, str):
        return False
    parts = value.split("/")
    if len(parts) != 3 or "/".join(parts[:2]) != ROOT_PREFIX:
        return False
    try:
        assert_assertion_id(parts[2])
    except ValueError:
        return False
    return True


def check_scoped(manifest: Manifest, assertion_ids: list[str]) -> None:
    """Every assertion's module must sit under one of the manifest's roots."""
    outside = sorted(assertion_id for assertion_id in assertion_ids if root_of(assertion_id) not in manifest.roots)
    if outside:
        raise IntegrityError(
            f"{plural(len(outside), 'module is', 'modules are')} outside the bundle's roots: {', '.join(outside)}."
        )


def overlapping(first: Manifest, second: Manifest) -> list[str]:
    """Roots claimed by both manifests; two bundles sharing any cannot be loaded together."""
    return sorted(set(first.roots) & set(second.roots))


def refuse_overlap(first: Manifest, second: Manifest) -> None:
    """Refuse two bundles that claim the same assertion: which module would answer is then undefined."""
    shared = overlapping(first, second)
    if shared:
        raise IntegrityError(
            f"Two bundles claim the same {plural(len(shared), 'assertion', 'assertions')}: {', '.join(shared)}."
        )
