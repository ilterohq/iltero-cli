"""The CI job the server verified for a stage, with one variant per CI system.

When a pipeline job opens a run or asks for its stage's token, it sends the
server the identity token its CI system issued to it. The server checks the
token before it answers, and the answer names the job that token described.
This is the server's message. The CLI keeps this copy of it, and the record
does not carry it. Another CI system adds its own module and its variant here.
"""

from __future__ import annotations

from typing import Annotated, TypeAlias

from pydantic import Field

from iltero.cloud.models.github_actions import GithubActionsIdentity

# One variant per CI system, chosen by its ``provider`` key.
CiIdentity: TypeAlias = Annotated[GithubActionsIdentity, Field(discriminator="provider")]
