"""Keeping a file the pipeline gave about an image, byte for byte. An image build and an external image scan both keep
the image's raw index this way."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.given import GivenFile
from iltero.assurance.run.stage import StageFiles


def keep_given_file(stage_files: StageFiles, given: GivenFile, path: Path, ref_id: str) -> EvidenceEntry:
    """Keep a file the pipeline gave, byte for byte, and return its register line.

    The line also names the file the pipeline gave, by its name and digest, which is the digest of the kept file
    because nothing changed it.
    """
    entry = stage_files.keep_given(path, given.data, given.media_type, ref_id)
    return dataclasses.replace(entry, source={"digest": given.digest, "name": given.path.name})
