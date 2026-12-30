"""The name the CLI knows Terraform by.

Each Terraform reader puts this name on what it reads. The Terraform tool
registers under it too, so the CLI can check that three readings come from
the tool that holds them to each other.
"""

from __future__ import annotations

from typing import Final

TOOL_NAME: Final = "terraform"
