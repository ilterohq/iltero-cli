"""Process-wide settings read from ``ILTERO_*`` environment variables.

Each variable is read by its exact upper-case name, so a lower-case variable of the same name, which a job may have
set earlier, never takes its place. Windows reads names without regard to case anyway. Every field is optional and
has no default: an unset or empty variable is ``None`` and the caller decides what that means (a documented default
directory, an error, or nothing). There is no ``.env`` file: a file in the working tree could set these for every
job that checks the tree out.

No credential is a settings field. ``ILTERO_ID_TOKEN`` is read from
``os.environ`` by the one package that uses it, so an offline command never
loads a credential and no settings object can be dumped into a log with one
inside. ``ILTERO_TOKEN`` is not read at all.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class IlteroSettings(BaseSettings):
    """``ILTERO_*`` values as the process sees them."""

    model_config = SettingsConfigDict(env_file=None, env_ignore_empty=True, case_sensitive=True, extra="ignore")

    api_url: str | None = Field(
        validation_alias="ILTERO_API_URL", default=None, description="Base URL of the server's API."
    )
    scratch_dir: Path | None = Field(
        validation_alias="ILTERO_SCRATCH_DIR", default=None, description="Scratch directory; never the working tree."
    )
    opa_path: Path | None = Field(
        validation_alias="ILTERO_OPA_PATH",
        default=None,
        description="Alternative opa binary; accepted only if its digest matches the pin.",
    )
    signing_keys_file: Path | None = Field(
        validation_alias="ILTERO_SIGNING_KEYS_FILE",
        default=None,
        description="The server's signing keys file, which lists the public keys that server signs with.",
    )
    cache_dir: Path | None = Field(
        validation_alias="ILTERO_CACHE_DIR",
        default=None,
        description="The cache folder for the pinned scanners. It must be outside the git repository.",
    )
