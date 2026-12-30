"""What ``iltero identity extract`` writes: one unit's resource identities document, from its state alone.

The document is written once and never replaced: it names the state it was
read from and the tool that wrote it, and says in its own fields that what
left the state was not checked — that is post-deploy's to say, inside the
record, where the apply log shows it.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.iac.resource_identities import (
    KIND,
    Generator,
    IdentityRecord,
    ResourceIdentities,
)
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.iac.state_digest import digested
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.iac.unit_identity import unit_identity
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.assurance.run.layout import OutLayout
from iltero.core.fs import create_new, ensure_output_dir
from iltero.version import TOOL_NAME, __version__

# What a document read from a state alone cannot say: which objects the apply removed.
NOT_CHECKED_REMOVALS = (
    "The CLI did not check which objects left the state. The post-deploy stage reports that from the apply log."
)
# The document holds identifiers only, and is private like every file a command writes.
DOCUMENT_MODE = 0o600


@dataclass(frozen=True)
class Extracted:
    """The document written, and what to tell the person who asked for it.

    The text is built here rather than in the command: whether to warn
    depends on what the document says, and a command never branches on that.
    """

    path: Path
    document: ResourceIdentities

    @property
    def lines(self) -> list[str]:
        """The counts: how many were resolved, and how many were not, per reason."""
        reasons = Counter(entry.reason for entry in self.document.unresolved)
        return [
            f"{len(self.document.resolved)} resolved, {len(self.document.unresolved)} unresolved",
            *(f"  {reason}: {count}" for reason, count in sorted(reasons.items())),
        ]

    @property
    def warnings(self) -> list[str]:
        """What the counts alone would let a reader misread."""
        return [NOT_CHECKED_REMOVALS]


def resource_identities_document(record: IdentityRecord, unit: str) -> ResourceIdentities:
    """The unit's resource identities document: ``record``, named for its unit and for the tool that wrote it."""
    return ResourceIdentities.model_validate(
        {
            **record.model_dump(mode="json", by_alias=True),
            "apiVersion": API_VERSION,
            "kind": KIND,
            "metadata": {"generator": Generator(name=TOOL_NAME, version=__version__).model_dump(mode="json")},
            "unit": unit,
        }
    )


def extract_identities(state: Path, iac_tool: IacTool, unit: str, out_dir: Path, policy: RedactionPolicy) -> Extracted:
    """Read a state ``iac_tool`` wrote and write the unit's resource identities document.

    The document names the state as a local run does: by the digest of the state as ``policy`` leaves it.
    An existing document is never replaced.
    """
    reading = iac_tool.read_state(state)
    document = resource_identities_document(
        unit_identity(
            unit=unit,
            state=digested(TOOL_RUN_DIGESTS, reading, policy, named=f"{state}"),
            read_from="state_file",
            removal=None,
        ),
        unit,
    )
    path = OutLayout(out_dir, unit).resource_identities_file
    ensure_output_dir(path.parent)
    create_new(path, canonical_bytes(document.model_dump(mode="json", by_alias=True)), mode=DOCUMENT_MODE)
    return Extracted(path, document)
