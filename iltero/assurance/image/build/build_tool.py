"""What every image build tool gives the CLI about an image it pushed, in terms that name no tool.

A build tool can write a metadata file that says which image it pushed, by
its digest, and under which names. That file is the pipeline's own link from
a tag to the digest. Each tool the CLI reads is one adapter module that
implements ``BuildTool``. The registry in ``assurance.image.build.build_tools``
lists them.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from iltero_schemas.redaction.common.policy import ExemptPaths


@dataclass(frozen=True)
class PushedImage:
    """What a build tool's metadata file says it pushed: the image's digest, and the names it pushed it under."""

    digest: str
    # Each name as the tool wrote it: a repository, with a tag when the build gave one.
    names: tuple[str, ...]
    # Whether the tool says it pushed an index, an image built for several platforms; ``None`` when it does not say.
    pushed_index: bool | None
    # The commit the tool's own provenance says it built from; ``None`` when it names none, as for a build of a local
    # folder rather than a Git repository.
    commit: str | None
    # Where the tool wrote the commit, as the contract names the place; ``None`` when it names no commit.
    commit_read_from: str | None


class BuildTool(Protocol):
    """One image build tool. It says how to read the metadata file the tool writes."""

    # The tool's name. It is the tool's key in the registry.
    name: str
    # The tool's name as a person writes it. Help text shows it.
    display_name: str
    # The command that writes the metadata file, as a person types it, with an uppercase word for the file.
    metadata_command: str
    # The largest metadata file of the tool the contract reads.
    max_metadata_bytes: int

    def read_metadata(self, data: bytes, path: Path) -> PushedImage:
        """What the metadata file ``data``, read from ``path``, says was pushed. A file the tool did not write raises
        ``InvalidInputError``."""
        ...

    def secret_id_lists_in_metadata(self, document: Any) -> ExemptPaths:
        """The places in the metadata file ``document`` that hold a list of secret ids the contract's check accepts,
        each with the reason. The redaction check lets each through and still checks every id. A place is returned
        only when it holds such a list."""
        ...

    def secret_id_lists_in_statement(self, statement: Any) -> ExemptPaths:
        """The places in the decoded ``statement`` of a build's attestation that hold a list of secret ids the
        contract's check accepts, each with the reason. Empty unless the statement says the tool's builder wrote it.
        The statement names its own builder, so every registered tool is asked."""
        ...
