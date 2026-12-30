"""The files attached to a build's image: each record is checked against the run statement as image admission checks
it, nothing is written unless every record passes, and the index describes the bytes that were written."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from iltero_schemas.admission import admit_image
from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS
from iltero_schemas.models.common.units_file import MAX_UNITS
from iltero_schemas.models.image.attached_build_record import (
    ATTACHED_BUILD_RECORD_ARTIFACT_TYPE,
    EMPTY_CONFIG_DIGEST,
    EMPTY_CONFIG_MEDIA_TYPE,
    RECORD_LAYER_MEDIA_TYPE,
    RUN_STATEMENT_LAYER_MEDIA_TYPE,
    read_attached_build_record,
)
from iltero_schemas.statement import RUN_STATEMENT_FILE_NAME
from iltero_schemas.vectors.vector_admission import expectations_of

from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.image.build import attachment
from iltero.assurance.image.build.attachment import (
    ATTACHMENT_DIR,
    INDEX_FILE,
    Attachment,
    UnitRecord,
    build_attachment,
    read_unit_records,
    refuse_existing_attachment,
    write_attachment,
)
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError
from tests.image_attachment import (
    ADMITTED,
    CASES,
    IMAGE_DIGEST,
    ORGANIZATION,
    RUN_ID,
    UNIT,
    files_of,
    trust_the_keys_of,
    unit_record,
    write_record_bytes,
    write_records,
)
from tests.signing_keys_helper import signing_keys_source, trust_keys


@pytest.fixture
def trusted(monkeypatch: pytest.MonkeyPatch) -> None:
    trust_the_keys_of(monkeypatch, ADMITTED)


def _attachment(name: str = ADMITTED, *, organization: str = ORGANIZATION) -> Attachment:
    _, statement = files_of(name)
    signing_keys = signing_keys_source().required_file()
    return build_attachment([unit_record(name)], statement, signing_keys, organization_id=organization)


def test_the_records_of_a_run_are_read_with_their_unit_and_run(tmp_path: Path) -> None:
    write_records(tmp_path)
    [record] = read_unit_records(tmp_path)
    assert (record.unit, record.run_id, record.data) == (UNIT, RUN_ID, files_of(ADMITTED)[0])


def test_a_folder_with_no_records_is_an_input_error(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="no records here"):
        read_unit_records(tmp_path)
    (tmp_path / "units").mkdir()
    with pytest.raises(InvalidInputError, match="holds no unit's record"):
        read_unit_records(tmp_path)


def test_a_unit_folder_without_a_record_is_an_input_error(tmp_path: Path) -> None:
    (tmp_path / "units" / "root").mkdir(parents=True)
    with pytest.raises(InvalidInputError, match="has no record"):
        read_unit_records(tmp_path)


def test_a_record_past_its_limit_is_refused_unread(tmp_path: Path) -> None:
    write_records(tmp_path)
    (tmp_path / "units" / UNIT / "car.json").write_bytes(b" " * (RECORD_LIMITS.max_bytes + 1))
    with pytest.raises(InvalidInputError, match="larger than"):
        read_unit_records(tmp_path)


def test_a_file_that_is_not_a_record_is_an_input_error(tmp_path: Path) -> None:
    write_records(tmp_path)
    (tmp_path / "units" / UNIT / "car.json").write_bytes(b'{"kind": "ChangeAssuranceRecord"}')
    with pytest.raises(InvalidInputError, match="not a record that this CLI reads"):
        read_unit_records(tmp_path)


def test_a_record_in_another_units_folder_is_an_input_error(tmp_path: Path) -> None:
    write_records(tmp_path)
    (tmp_path / "units" / UNIT).rename(tmp_path / "units" / "other")
    with pytest.raises(InvalidInputError, match="not for the folder's unit"):
        read_unit_records(tmp_path)


def test_records_of_two_runs_are_an_input_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A record's run is bound by its digests, so a second run's record cannot be made from the vector by an edit.
    write_records(tmp_path)
    (tmp_path / "units" / "worker").mkdir()
    runs = {UNIT: RUN_ID, "worker": "1c0a4d63-7d2f-4e4b-8a1f-3b8e6c2d9f54"}
    monkeypatch.setattr(attachment, "_read_unit", lambda out_dir, unit: UnitRecord(unit, b"{}", runs[unit]))
    with pytest.raises(InvalidInputError, match="more than one run"):
        read_unit_records(tmp_path)


def test_a_record_the_statement_lists_is_checked_and_written_as_it_was_read(trusted: None) -> None:
    record, statement = files_of(ADMITTED)
    built = _attachment()
    assert dict(built.files) == {f"{UNIT}.record.json": record, RUN_STATEMENT_FILE_NAME: statement}
    assert (built.run_id, built.units) == (RUN_ID, (UNIT,))


def test_the_index_names_each_layer_by_the_digest_and_size_of_the_bytes_written(trusted: None) -> None:
    record, statement = files_of(ADMITTED)
    index = json.loads(_attachment().index)
    assert index["artifact_type"] == ATTACHED_BUILD_RECORD_ARTIFACT_TYPE
    assert index["run_id"] == RUN_ID
    [unit] = index["units"]
    assert unit["unit"] == UNIT
    assert unit["layers"] == [
        {
            "file": f"{UNIT}.record.json",
            "media_type": RECORD_LAYER_MEDIA_TYPE,
            "digest": digest(record),
            "size": len(record),
        },
        {
            "file": RUN_STATEMENT_FILE_NAME,
            "media_type": RUN_STATEMENT_LAYER_MEDIA_TYPE,
            "digest": digest(statement),
            "size": len(statement),
        },
    ]


def test_the_index_names_the_image_and_its_platform_images_as_subjects(trusted: None) -> None:
    record, _ = files_of(ADMITTED)
    change = json.loads(record)["change"]
    [unit] = json.loads(_attachment().index)["units"]
    assert unit["subjects"] == [change["image"]["digest"], *change["platform_digests"]]
    assert unit["subjects"][0] == IMAGE_DIGEST


def test_the_index_is_canonical_json(trusted: None) -> None:
    index = _attachment().index
    assert index == canonical_bytes(json.loads(index))


@pytest.mark.parametrize("subject", [IMAGE_DIGEST, "platform"])
def test_a_manifest_made_from_the_index_is_admitted_by_the_contract(trusted: None, subject: str) -> None:
    """The program that attaches the files builds the manifest from the index, as image admission reads it later."""
    built = _attachment()
    [unit] = json.loads(built.index)["units"]
    image_digest = unit["subjects"][0] if subject == IMAGE_DIGEST else unit["subjects"][1]
    record_layer, statement_layer = unit["layers"]
    manifest = canonical_bytes(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "artifactType": json.loads(built.index)["artifact_type"],
            "config": {"mediaType": EMPTY_CONFIG_MEDIA_TYPE, "digest": EMPTY_CONFIG_DIGEST, "size": 2},
            "layers": [
                {"mediaType": layer["media_type"], "digest": layer["digest"], "size": layer["size"]}
                for layer in (record_layer, statement_layer)
            ],
            "subject": {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": image_digest,
                "size": 1024,
            },
        }
    )
    read = read_attached_build_record(manifest, image_digest)
    assert (read.record.digest, read.run_statement.digest) == (record_layer["digest"], statement_layer["digest"])
    files = dict(built.files)
    decision = admit_image(
        image_digest,
        manifest,
        files[record_layer["file"]],
        files[statement_layer["file"]],
        expectations_of(CASES[ADMITTED]["expectations"]),
        keys=signing_keys_source().keys(),
        signature_check=es256_signature_verifies,
    )
    assert decision.admitted, decision.sentence


def test_a_statement_for_another_organization_than_the_link_is_refused(trusted: None) -> None:
    with pytest.raises(IntegrityError, match="a different organization from the one this project is linked to"):
        _attachment(organization="0f6e4c3a-1b2c-4d5e-8f90-abcdef123456")


def test_a_run_that_did_not_end_closed_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    trust_the_keys_of(monkeypatch, "run_abandoned")
    with pytest.raises(IntegrityError, match="did not end closed"):
        _attachment("run_abandoned")


def test_a_statement_that_lists_a_unit_with_no_record_is_refused(trusted: None) -> None:
    with pytest.raises(IntegrityError, match="lists unit worker, which has no record here"):
        _attachment("admitted_from_a_run_of_two_units")


@pytest.mark.parametrize(
    "name",
    [
        "statement_signed_with_a_revoked_key",
        "record_of_a_scan_of_an_external_image",
        "record_of_a_deploy_of_an_image",
        "record_of_a_run_the_tool_opened",
        "an_earlier_copy_a_later_record_replaced",
    ],
)
def test_a_record_the_contract_refuses_is_an_integrity_failure(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    trust_the_keys_of(monkeypatch, name)
    with pytest.raises(IntegrityError) as raised:
        _attachment(name)
    assert raised.value.message.startswith(f"Unit {UNIT}: ")


def test_a_refused_statement_says_to_get_the_server_s_current_signing_keys_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A file that lists no key does not list the development key that signed the vector.
    trust_keys(monkeypatch, {})
    with pytest.raises(IntegrityError) as raised:
        _attachment()
    assert "could not be verified" in raised.value.message
    assert "This check only catches mistakes. Image admission enforces the decision." in raised.value.message
    assert "get its current signing keys file" in raised.value.message


def test_a_refusal_other_than_a_statement_not_verified_has_no_key_advice(monkeypatch: pytest.MonkeyPatch) -> None:
    name = "record_of_a_deploy_of_an_image"
    trust_the_keys_of(monkeypatch, name)
    with pytest.raises(IntegrityError) as raised:
        _attachment(name)
    assert "signing keys file" not in raised.value.message


def test_one_failing_unit_gives_no_files_at_all(trusted: None) -> None:
    _, statement = files_of(ADMITTED)
    other_record = unit_record("record_of_a_deploy_of_an_image", unit="worker")
    with pytest.raises(IntegrityError, match="Unit worker"):
        build_attachment(
            [unit_record(), other_record],
            statement,
            signing_keys_source().required_file(),
            organization_id=ORGANIZATION,
        )


def test_a_failing_check_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    trust_keys(monkeypatch, {})
    statement = write_records(tmp_path)
    with pytest.raises(IntegrityError):
        build_attachment(
            read_unit_records(tmp_path), statement, signing_keys_source().required_file(), organization_id=ORGANIZATION
        )
    assert not (tmp_path / ATTACHMENT_DIR).exists()


def test_the_files_are_written_privately_with_the_index_last(
    tmp_path: Path, trusted: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    written: list[str] = []
    real = attachment.create_new
    monkeypatch.setattr(
        attachment, "create_new", lambda path, data, *, mode: (written.append(path.name), real(path, data, mode=mode))
    )
    folder = write_attachment(tmp_path, _attachment())
    assert folder == tmp_path / ATTACHMENT_DIR
    assert written == [f"{UNIT}.record.json", RUN_STATEMENT_FILE_NAME, INDEX_FILE]
    assert sorted(path.name for path in folder.iterdir()) == sorted(written)
    # File modes mean nothing on Windows.
    if os.name == "posix":
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in folder.iterdir())


def test_a_folder_that_exists_is_never_written_into(tmp_path: Path, trusted: None) -> None:
    (tmp_path / ATTACHMENT_DIR).mkdir()
    with pytest.raises(UsageError, match="exists already"):
        refuse_existing_attachment(tmp_path)
    with pytest.raises(UsageError, match="exists already"):
        write_attachment(tmp_path, _attachment())
    assert list((tmp_path / ATTACHMENT_DIR).iterdir()) == []


def test_a_record_that_is_not_canonical_is_an_input_error(tmp_path: Path) -> None:
    write_records(tmp_path)
    (tmp_path / "units" / UNIT / "car.json").write_bytes(
        json.dumps(json.loads(files_of(ADMITTED)[0]), indent=2).encode()
    )
    with pytest.raises(InvalidInputError, match="not a record that this CLI reads"):
        read_unit_records(tmp_path)


def test_the_record_of_a_deployment_is_an_input_error(tmp_path: Path) -> None:
    write_record_bytes(tmp_path, files_of("record_of_a_deploy_of_an_image")[0])
    with pytest.raises(InvalidInputError, match="not the record of an image build"):
        read_unit_records(tmp_path)


def test_more_units_than_a_run_may_have_is_an_input_error(tmp_path: Path) -> None:
    for number in range(MAX_UNITS + 1):
        (tmp_path / "units" / f"unit{number}").mkdir(parents=True)
    with pytest.raises(InvalidInputError, match=f"more than {MAX_UNITS} units"):
        read_unit_records(tmp_path)


def test_a_refusal_names_three_problems_and_counts_the_rest(trusted: None) -> None:
    _, statement = files_of(ADMITTED)
    deployment = [unit_record("record_of_a_deploy_of_an_image", unit=f"unit{number}") for number in range(5)]
    with pytest.raises(IntegrityError) as raised:
        build_attachment(deployment, statement, signing_keys_source().required_file(), organization_id=ORGANIZATION)
    message = raised.value.message
    assert message.count("Unit unit") == 3
    assert message.endswith("2 more problems.")
