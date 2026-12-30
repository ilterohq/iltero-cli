"""Where a run's artifacts go, as the server names it in each run answer. One variant per storage provider.

With ``--store``, the CLI stores a stage's record and the files it cites
there. Each variant checks the store's shape and no more.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import STORE_PREFIX_MAX_BYTES, Timestamp
from pydantic import Field

# An S3 prefix: ``s3://`` with the bucket and at least one folder, ending with ``/``.
S3_PREFIX_PATTERN: Final = r"^s3://[a-z0-9][a-z0-9-]{1,61}[a-z0-9]/([A-Za-z0-9_=-][A-Za-z0-9_.=-]*/)+$"
# A KMS key named by its id alone: a UUID, or a multi-Region key id.
_ENCRYPTION_KEY_ID: Final = r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$"


class S3ArtifactStore(StrictModel):
    """A run's storage in an S3 bucket, whose objects S3 Object Lock keeps until a date."""

    provider: Literal["aws"]
    # The prefix's last folder is the run's id. The contract's path rules keep ``<prefix><hex>/<path>`` within S3's
    # 1,024-byte key limit, so the prefix may be as long as the contract allows and no longer.
    uri_prefix: Annotated[str, Field(pattern=S3_PREFIX_PATTERN, max_length=STORE_PREFIX_MAX_BYTES)]
    retention_until: Timestamp
    retention_mode: Literal["COMPLIANCE"]
    # Null when the bucket uses its default encryption.
    encryption_key_id: Annotated[str, Field(pattern=_ENCRYPTION_KEY_ID)] | None


ArtifactStore = Annotated[S3ArtifactStore, Field(discriminator="provider")]
