"""Reading the metadata file ``docker buildx build --metadata-file`` writes, and where a provenance lists secret ids.

The shared contract reads what every reader of a build record must read the
same way: the digest of the image Buildx pushed (``containerimage.digest``),
the names it pushed it under (``image.name``), and the commit its provenance
names for a build of a Git repository. This adapter adds what only the CLI
needs: whether ``containerimage.descriptor`` says it pushed an index, and where the
metadata file or an attestation lists only the ids of the build's secrets.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Final

from iltero_schemas.models.common.nested_value import value_at
from iltero_schemas.models.image.build_secrets import (
    METADATA_SECRET_IDS_KEYS,
    STATEMENT_SECRET_IDS_KEYS,
    check_build_secret_ids,
    is_buildkit_provenance_v0_2,
)
from iltero_schemas.models.image.buildx import MAX_METADATA_BYTES, build_metadata_of
from iltero_schemas.models.image.naming import INDEX_MEDIA_TYPES
from iltero_schemas.redaction.common.paths import PathPattern
from iltero_schemas.redaction.common.policy import ExemptPaths

from iltero.assurance.adapters._io import parse_json
from iltero.assurance.image.build.build_tool import PushedImage
from iltero.core.exceptions import InvalidInputError

# The descriptor of what Buildx pushed, whose media type says whether it is an index.
_DESCRIPTOR_KEY: Final = "containerimage.descriptor"
# What separates the names in ``image.name``.
_NAME_SEPARATOR: Final = ","
# Where the provenance of a build of a Git repository lists the secrets the build was given, such as
# ``GIT_AUTH_TOKEN``, as a path pattern. The provenance is one top-level key whose name holds dots.
_SECRET_IDS: Final = PathPattern('["buildx.build.provenance"].invocation.parameters.secrets', METADATA_SECRET_IDS_KEYS)
# Where a build's attestation lists them, in its decoded statement of the same provenance.
_STATEMENT_SECRET_IDS: Final = PathPattern(".".join(STATEMENT_SECRET_IDS_KEYS), STATEMENT_SECRET_IDS_KEYS)
# The contract's name for where a build record's commit was read from: the provenance in the metadata file.
_COMMIT_READ_FROM: Final = "buildx_provenance"
_WHY_THE_ID_LIST_IS_LET_THROUGH: Final = "Buildx lists the id of each secret the build was given"


class Buildx:
    """Docker Buildx, as a ``BuildTool``."""

    name: str = "buildx"
    display_name: str = "Docker Buildx"
    metadata_command: str = "docker buildx build --push --metadata-file METADATA.json ..."
    max_metadata_bytes: int = MAX_METADATA_BYTES

    def read_metadata(self, data: bytes, path: Path) -> PushedImage:
        """The digest, the names and the commit Buildx says it pushed and built from. Refuse a file it did not write."""
        try:
            named = build_metadata_of(data)
        except ValueError as exc:
            raise InvalidInputError(
                f"{path}: This is not a metadata file of an image that Buildx pushed: {exc}"
            ) from None
        document = parse_json(data, str(path), markers_allowed=False)
        descriptor = document.get(_DESCRIPTOR_KEY)
        media_type = descriptor.get("mediaType") if isinstance(descriptor, dict) else None
        return PushedImage(
            digest=named.image_digest,
            names=tuple(name.strip() for name in named.image_names if name.strip()),
            pushed_index=None if not isinstance(media_type, str) else media_type in INDEX_MEDIA_TYPES,
            commit=named.commit,
            commit_read_from=None if named.commit is None else _COMMIT_READ_FROM,
        )

    def secret_id_lists_in_metadata(self, document: Any) -> ExemptPaths:
        """The provenance's list of secret ids, when the file holds a list the contract's check accepts."""
        return _rule_if_listed(document, _SECRET_IDS, METADATA_SECRET_IDS_KEYS)

    def secret_id_lists_in_statement(self, statement: Any) -> ExemptPaths:
        """The same list in an attestation's statement, when the statement says BuildKit wrote it."""
        if not is_buildkit_provenance_v0_2(statement):
            return ()
        return _rule_if_listed(statement, _STATEMENT_SECRET_IDS, STATEMENT_SECRET_IDS_KEYS)


def _rule_if_listed(document: Any, pattern: PathPattern, keys: tuple[str, ...]) -> ExemptPaths:
    """``pattern`` with its reason, when ``document`` holds at ``keys`` a list of secret ids the contract accepts."""
    listed = value_at(document, keys)
    if not isinstance(listed, list):
        return ()
    try:
        check_build_secret_ids(listed, "the list of the build's secrets")
    except ValueError:
        return ()
    return ((pattern, _WHY_THE_ID_LIST_IS_LET_THROUGH),)
