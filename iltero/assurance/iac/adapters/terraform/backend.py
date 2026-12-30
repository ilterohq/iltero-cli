"""Where Terraform keeps a unit's state, read from the working directory after ``terraform init``.

A backend is where Terraform stores the state. ``terraform init`` records the
configured backend in a file in Terraform's data directory. That directory is
``.terraform`` unless the ``TF_DATA_DIR`` environment variable names another.
The local backend keeps the state in a file in the working directory, and the
inmem backend keeps it only in memory. With no backend block, init records
nothing, and the state is kept in a local file. Terraform's backends are built
into Terraform, so the list below is all of them. A type not on it is refused.

The record can hold the backend's settings, credentials included. This module
takes only the backend's type, and never shows anything else from the file.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from iltero.assurance.adapters._io import load_json, mapping, text
from iltero.assurance.iac.readings import StateStore
from iltero.core.exceptions import InvalidInputError

# Terraform's data directory in the working directory, unless the environment variable names another.
DATA_DIR = ".terraform"
DATA_DIR_VARIABLE = "TF_DATA_DIR"
# The file in the data directory where init records the backend.
BACKEND_FILE = "terraform.tfstate"
# The record holds one backend's settings: a few kilobytes.
MAX_BACKEND_BYTES = 1024 * 1024
# The format version of the record this reader knows.
SUPPORTED_VERSION = 3
# The backends whose state is lost with the working directory or the process.
LOST_WITH_THE_DIRECTORY = frozenset({"local", "inmem"})
# The backends that keep the state outside the working directory, as Terraform 1.14 names them.
# ``cloud`` is what init records for a ``cloud`` block.
KEPT_ELSEWHERE = frozenset(
    {"azurerm", "cloud", "consul", "cos", "gcs", "http", "kubernetes", "oci", "oss", "pg", "remote", "s3"}
)
NO_BACKEND = StateStore(local=True, described="no backend is recorded")


def backend_file(directory: Path, environ: Mapping[str, str]) -> Path:
    """Where init records the backend for ``directory``. Terraform reads a relative data directory from there."""
    return directory / (environ.get(DATA_DIR_VARIABLE) or DATA_DIR) / BACKEND_FILE


def read_backend(directory: Path, environ: Mapping[str, str]) -> StateStore:
    """The backend that init recorded for ``directory``. None recorded means the state is in a local file."""
    path = backend_file(directory, environ)
    # A link or a directory at the path is not "nothing recorded": reading it refuses it.
    if not os.path.lexists(path):
        return NO_BACKEND
    document = load_json(path, max_bytes=MAX_BACKEND_BYTES, required_keys=("version",)).document
    if document["version"] != SUPPORTED_VERSION:
        raise InvalidInputError(f"{path}: This file is not a backend record of format version {SUPPORTED_VERSION}.")
    backend = document.get("backend")
    if backend is None:
        return NO_BACKEND
    kind = text(mapping(backend, f"{path}: backend"), "type", f"{path}: backend")
    if kind not in LOST_WITH_THE_DIRECTORY | KEPT_ELSEWHERE:
        raise InvalidInputError(f"{path}: Terraform has no backend of this type.")
    return StateStore(local=kind in LOST_WITH_THE_DIRECTORY, described=f"the {kind} backend")
