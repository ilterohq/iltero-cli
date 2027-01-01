"""``iac check --store``: keep the record and every file it cites in the run's storage.

The server is the fake of ``test_iac_check_tracked.py``. The cloud is replaced by a fake that keeps what it is
given, so these tests check which files the CLI stores and what it says; ``tests/unit/cloud/artifacts`` checks how
they reach the cloud.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest
from iltero_schemas.audit_package import cited_file_store_key, record_store_key
from iltero_schemas.canonical import digest
from iltero_schemas.canonical.common.encoding import canonical_bytes

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.run.explain import plural
from iltero.cloud.artifacts import aws
from iltero.cloud.artifacts.aws import AWS_S3
from iltero.cloud.artifacts.protocol import ArtifactFile, Stored
from iltero.cloud.artifacts.store import NO_STORE, UPLOAD_SKIPPED, store_stage, upload_may_follow
from iltero.cloud.models.artifact_store import ArtifactStore
from iltero.cloud.models.aws_artifact_store import S3ArtifactStore
from iltero.cloud.submit import UploadReport
from iltero.commands._check_output import CheckOutput
from iltero.commands._params import Format
from iltero.commands.iac import check as check_command
from iltero.core.exceptions import RecordNotSavedError
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import artifact_store
from tests.unit.commands.iac.test_iac_check_tracked import Tracked, _head, _terms

RECORD_PATH = "units/root/car.json"


class _Cloud:
    """Keeps every file it is asked to store, and answers each as newly stored."""

    def __init__(self) -> None:
        self.stored: list[ArtifactFile] = []
        self.stores: list[ArtifactStore] = []

    def store(self, store: ArtifactStore, files: Sequence[ArtifactFile]) -> list[Stored]:
        self.stores.append(store)
        self.stored.extend(files)
        return [Stored.STORED for _ in files]


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    """A tracked run whose server names storage for it."""
    job = Tracked(tmp_path, monkeypatch, capsys)
    terms = _terms(_head(job.project))
    job.serve_terms(
        {**terms, "artifact_store": artifact_store(uri_prefix=f"s3://acme-evidence/runs/{terms['run_id']}/")}
    )
    return job


@pytest.fixture
def cloud(monkeypatch: pytest.MonkeyPatch) -> _Cloud:
    fake = _Cloud()
    monkeypatch.setattr(AWS_S3, "store", fake.store)
    return fake


def test_store_keeps_the_record_and_every_file_it_cites(tracked: Tracked, cloud: _Cloud) -> None:
    code, output = tracked.tracked("--store")
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    car = tracked.record()
    record = (tracked.tmp_path / "out" / "units" / "root" / "car.json").read_bytes()
    stored = {file.name: file for file in cloud.stored}
    record_hex = digest(record).removeprefix("sha256:")
    assert f"{record_hex}/car.json" in stored
    for ref in car.evidence_refs:
        file = stored[f"{ref.digest.removeprefix('sha256:')}/{ref.path}"]
        assert digest(file.content) == ref.digest and file.path == ref.path
    assert len(cloud.stored) == len({(ref.digest, ref.path) for ref in car.evidence_refs}) + 1
    assert cloud.stores[0].uri_prefix.endswith(f"/{car.run.id}/")
    assert f"Stored the record and the {plural(len(cloud.stored) - 1, 'file', 'files')} it cites" in output
    assert cloud.stored[-1].path == RECORD_PATH, "the record is stored after every file it cites"
    assert all(
        file.media_type == ref.media_type
        for ref in car.evidence_refs
        for file in stored.values()
        if file.path == ref.path
    )
    assert f"{cloud.stores[0].uri_prefix}{record_hex}/car.json." in " ".join(output.split())


def test_each_stored_name_is_the_contract_key_without_the_run_folder(tracked: Tracked, cloud: _Cloud) -> None:
    code, output = tracked.tracked("--store")
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    car = tracked.record()
    run_id = car.run.id
    expected = {record_store_key(run_id, digest(file.content)) for file in cloud.stored if file.path == RECORD_PATH}
    expected |= {cited_file_store_key(run_id, ref.digest, ref.path) for ref in car.evidence_refs}
    assert {f"{run_id}/{file.name}" for file in cloud.stored} == expected


def test_store_in_a_run_that_keeps_no_artifacts_stores_nothing_and_says_so(tracked: Tracked, cloud: _Cloud) -> None:
    tracked.serve_terms(_terms(_head(tracked.project)))
    code, output = tracked.tracked("--store")
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert cloud.stored == [] and NO_STORE in " ".join(output.split())


def test_a_store_that_fails_exits_7_and_says_the_store_may_be_partial(
    tracked: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(store: ArtifactStore, files: Sequence[ArtifactFile]) -> list[Stored]:
        raise RecordNotSavedError("units/root/car.json: The run's storage refused the file (AccessDenied: no)")

    monkeypatch.setattr(AWS_S3, "store", refuse)
    code, output = tracked.tracked("--store")
    assert code == ExitCode.RECORD_NOT_SAVED
    assert "The store stopped while writing, so the run's storage may hold only some" in " ".join(output.split())
    assert "AccessDenied" in output


def test_without_the_cloud_s_client_the_check_stops_before_the_stage_runs(
    tracked: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aws, "_CLIENT_INSTALLED", False)
    code, output = tracked.tracked("--store")
    assert code == ExitCode.USAGE_ERROR and "pip install 'iltero-cli[aws]'" in output
    assert not (tracked.tmp_path / "out" / "units" / "root" / "car.json").exists()


def test_the_files_are_stored_before_anything_is_uploaded(
    tracked: Tracked, cloud: _Cloud, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = tracked.accept_uploads()
    sent_before: list[int] = []

    def store(store: ArtifactStore, files: Sequence[ArtifactFile]) -> list[Stored]:
        sent_before.append(len(server.requests))
        return cloud.store(store, files)

    monkeypatch.setattr(AWS_S3, "store", store)
    code, output = tracked.tracked("--store", "--upload")
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert sent_before == [0] and server.requests


def test_store_needs_a_project_linked_to_a_server(tracked: Tracked, cloud: _Cloud) -> None:
    tracked.unlink()
    code, output = tracked.run("--store")
    assert code == ExitCode.USAGE_ERROR and "--store" in output
    assert cloud.stored == []


def test_a_cited_file_edited_after_the_stage_is_never_stored(tracked: Tracked, cloud: _Cloud) -> None:
    code, output = tracked.tracked()
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    car = tracked.record()
    edited = tracked.tmp_path / "out" / car.evidence_refs[0].path
    edited.write_bytes(edited.read_bytes() + b" ")
    report = store_stage(
        S3ArtifactStore.model_validate(tracked.terms["artifact_store"]),
        out_dir=tracked.tmp_path / "out",
        unit="root",
        run_id=car.run.id,
    )
    assert report.exit_code == ExitCode.INTEGRITY_FAILED and cloud.stored == []
    assert report.error is not None and report.lines == ()
    assert report.error.startswith("The store stopped before it wrote any file. ")
    assert "not the ones the record names" in report.error


def test_a_stopped_store_or_upload_says_why_on_stderr_and_its_progress_on_stdout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    report = UploadReport(ExitCode.RECORD_NOT_SAVED, ("Sent the results.",), (), "It stopped.")
    code = CheckOutput(Format.TEXT, SigningKeysSource(None, option_offered=False)).step("upload", report)
    captured = capsys.readouterr()
    assert code == ExitCode.RECORD_NOT_SAVED
    assert captured.out.strip() == "Sent the results." and captured.err.strip() == "Error: It stopped."


def test_a_store_that_finds_an_integrity_failure_stops_the_upload(
    tracked: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = tracked.accept_uploads()

    def refused(*args: object, **kwargs: object) -> UploadReport:
        return UploadReport(ExitCode.INTEGRITY_FAILED, (), (), "The store stopped before it wrote any file. Changed.")

    monkeypatch.setattr(check_command, "store_stage", refused)
    code, output = tracked.tracked("--store", "--upload")
    assert code == ExitCode.INTEGRITY_FAILED
    assert UPLOAD_SKIPPED in " ".join(output.split())
    uploads = ("/assurance/events", "/assurance/records", "/assurance/resource/identities")
    assert not any(request.url.path.endswith(uploads) for request in server.requests)


@pytest.mark.parametrize(
    ("stored", "may"),
    [(ExitCode.OK, True), (ExitCode.RECORD_NOT_SAVED, True), (ExitCode.INTEGRITY_FAILED, False)],
)
def test_only_an_integrity_failure_of_the_store_stops_the_upload(stored: ExitCode, may: bool) -> None:
    """A store that could not write leaves the upload to its own checks. A record that does not hold is not sent."""
    assert upload_may_follow(stored) is may


def test_one_content_cited_at_two_paths_is_stored_as_two_files(tracked: Tracked, cloud: _Cloud) -> None:
    code, output = tracked.tracked("--store")
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    cloud.stored.clear()
    out = tracked.tmp_path / "out"
    car = tracked.record()
    first = car.evidence_refs[0]
    second_path = f"{first.path.rsplit('/', 1)[0]}/the-same-content.json"
    (out / second_path).parent.mkdir(parents=True, exist_ok=True)
    (out / second_path).write_bytes((out / first.path).read_bytes())
    second = first.model_copy(update={"path": second_path, "ref_id": "the-same-content"})
    refs = sorted([*car.evidence_refs, second], key=lambda ref: (ref.path, ref.ref_id))
    changed = car.model_copy(update={"evidence_refs": refs})
    record = canonical_bytes(changed.model_dump(mode="json", by_alias=True))
    (out / RECORD_PATH).write_bytes(record)
    report = store_stage(
        S3ArtifactStore.model_validate(tracked.terms["artifact_store"]),
        out_dir=out,
        unit="root",
        run_id=car.run.id,
    )
    assert report.exit_code == ExitCode.OK, report
    hex_digest = first.digest.removeprefix("sha256:")
    names = {file.name for file in cloud.stored}
    assert {f"{hex_digest}/{first.path}", f"{hex_digest}/{second_path}"} <= names
    assert len([file for file in cloud.stored if file.name.startswith(f"{hex_digest}/")]) == 2
