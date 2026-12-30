"""``iltero image check`` in a build run the server opened, with an attestation that lists the ids of the build's
secrets: the record keeps the file as given, and names the project's own redaction policy."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.canonical import change_digest
from iltero_schemas.change_types import IMAGE_BUILD
from iltero_schemas.models.common.checked_content import checked_image

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.redaction.policy import policy_from_config
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES
from tests.signing_keys_helper import signing_keys_source
from tests.unit.commands.image.test_image_check_tracked import Build

_ATTESTATION = IMAGE_FIXTURES / "attestation-image-git-context-secret-ids.sigstore.json"
_METADATA = IMAGE_FIXTURES / "buildx-metadata-git-context-attested.json"
_REPOSITORY = "127.0.0.1:5000/acme/hello"


def test_the_attestation_is_kept_as_given_and_the_recorded_policy_exempts_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    build = Build(tmp_path, monkeypatch, capsys)
    image_digest = json.loads(_METADATA.read_bytes())["containerimage.digest"]
    checked = checked_image(_REPOSITORY, image_digest).model_dump(mode="json")
    scope = build.reply()["scope"] | {"change_digest": change_digest(IMAGE_BUILD.change_type, "root", None, checked)}
    build.reply_changes = {"scope": scope}
    given = (
        *("--image", f"{_REPOSITORY}:attested@{image_digest}"),
        *("--build-metadata", str(_METADATA)),
        *("--image-index", str(IMAGE_FIXTURES / "image-index-git-context-attested.json")),
        *("--attestation", str(_ATTESTATION)),
        *("--test-report", str(IMAGE_FIXTURES / "junit-passing.xml")),
    )
    code, output = build.check(build=given)
    assert code == ExitCode.COVERAGE_GAP, output
    unit = tmp_path / "out" / "units" / "root"
    assert (unit / "plan" / "attestation.sigstore.json").read_bytes() == _ATTESTATION.read_bytes()
    policy = json.loads((unit / "plan" / "redaction-policy.json").read_bytes())
    built_in = policy_from_config(None)
    assert policy == built_in.as_dict() and policy["exempt_paths"] == []
    assert build.record().stages["plan"].redaction.policy.digest == built_in.digest
    assert (
        verify_record(
            load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
