"""Storing a unit's record and every file it cites in the run's storage, for ``--store``.

The server names the run's storage in each run answer, or none when the
run keeps no artifacts. The CLI then stores nothing, and says so. Otherwise it
stores the unit's record and each file in the record's evidence list. It
stores a file only when its bytes have the digest and size the record names.
Each file is kept under the run's folder as ``<hex digest>/<path the record
cites it by>``, and the record itself as ``<hex digest>/car.json``. The audit
package contract builds each key, so a reader finds a file by the same key.

The record keeps each file's storage location and lock date empty. Storing
again is safe, because a file already there is kept, and its lock is only ever
extended.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from iltero_schemas.audit_package import cited_file_store_key, record_store_key
from iltero_schemas.canonical.common.encoding import DIGEST_PREFIX, canonical_bytes, digest

from iltero.assurance.car.record_package import MAX_TOTAL_BYTES, read_member, read_record
from iltero.assurance.run.explain import plural
from iltero.assurance.run.layout import OutLayout
from iltero.cloud.artifacts.protocol import ArtifactFile, StorageProvider, Stored
from iltero.cloud.artifacts.registry import STORAGE_PROVIDERS
from iltero.cloud.models.artifact_store import ArtifactStore
from iltero.cloud.submit import UploadReport
from iltero.core.exceptions import IlteroError, IntegrityError, InvalidInputError, UsageError
from iltero.core.exit_codes import ExitCode

NO_STORE: Final = "The run keeps no artifacts, so --store stored nothing. Its files stay under --out."
# The media type the record is stored with.
RECORD_MEDIA_TYPE: Final = "application/json"


# Why ``--upload`` does not run after ``--store``: the store found that the record or a file it cites failed its checks.
UPLOAD_SKIPPED = (
    "The CLI did not upload the stage, because the store found that the record or a file it cites failed its checks."
)


def upload_may_follow(stored: ExitCode) -> bool:
    """Whether ``--upload`` may run after a store that ended with ``stored``. Not after an integrity failure."""
    return stored != ExitCode.INTEGRITY_FAILED


def storage_for(
    store: ArtifactStore | None, providers: Mapping[str, StorageProvider] = STORAGE_PROVIDERS
) -> StorageProvider | None:
    """The cloud ``store`` is in, with its client installed; ``None`` when the run keeps no artifacts.

    A check command calls it before the stage runs, so storage it cannot use stops the command before anything runs.
    """
    if store is None:
        return None
    storage = providers.get(store.provider)
    if storage is None:
        raise UsageError(f"The run's storage is in {store.provider}, which this version of the CLI cannot store in.")
    storage.check_installed()
    return storage


def store_stage(
    store: ArtifactStore | None,
    *,
    out_dir: Path,
    unit: str,
    run_id: str,
    providers: Mapping[str, StorageProvider] = STORAGE_PROVIDERS,
) -> UploadReport:
    """Store ``unit``'s record under ``out_dir`` and every file it cites in ``store``, the storage of the run
    ``run_id``. A failure is reported with its code, never raised."""
    layout = OutLayout(out_dir, unit)
    writing = False
    try:
        storage = storage_for(store, providers)
        if store is None or storage is None:
            return UploadReport(ExitCode.OK, (), (NO_STORE,), None)
        record_path = layout.relative(layout.car_file)
        record = read_member(out_dir, record_path)
        car, _ = read_record(layout.car_file)
        if canonical_bytes(car.model_dump(mode="json", by_alias=True)) != record:
            raise IntegrityError(
                f"{layout.car_file}: The bytes of this file are not the standard form of the record in it, "
                f"so the CLI did not store it."
            )
        if car.run.id != run_id:
            raise IntegrityError(
                f"{layout.car_file}: The record is of run {car.run.id}, not of this job's run {run_id}."
            )
        # The record goes last, so a record in storage means every file it cites was stored before it.
        files: dict[str, ArtifactFile] = {}
        total = len(record)
        for ref in car.evidence_refs:
            name = _name_below_run_folder(run_id, cited_file_store_key(run_id, ref.digest, ref.path))
            if name in files:
                continue
            content = read_member(out_dir, ref.path)
            if digest(content) != ref.digest or len(content) != ref.size_bytes:
                raise IntegrityError(f"{ref.path}: The file's bytes are not the ones the record names.")
            files[name] = ArtifactFile(ref.path, _hex(ref.digest), ref.media_type, content, name)
            total += len(content)
            if total > MAX_TOTAL_BYTES:
                raise InvalidInputError(f"The record and the files it cites hold more than {MAX_TOTAL_BYTES} bytes.")
        record_name = _name_below_run_folder(run_id, record_store_key(run_id, digest(record)))
        files.setdefault(
            record_name,
            ArtifactFile(record_path, _hex(digest(record)), RECORD_MEDIA_TYPE, record, record_name),
        )
        writing = True
        done = Counter(storage.store(store, list(files.values())))
    except IlteroError as exc:
        # Every check above runs before the first file is written, so a failure there leaves the storage as it was.
        where = (
            "The store stopped while writing, so the run's storage may hold only some of the files."
            if writing
            else "The store stopped before it wrote any file."
        )
        return UploadReport(exc.code, (), (), f"{where} {exc.message}")
    return UploadReport(
        ExitCode.OK,
        (
            f"Stored the record and the {plural(len(files) - 1, 'file', 'files')} it cites in {store.uri_prefix}: "
            f"{done[Stored.STORED]} new, and {done[Stored.ALREADY_STORED] + done[Stored.LOCK_EXTENDED]} already there "
            f"({done[Stored.LOCK_EXTENDED]} with the lock extended). The CLI does not compare the content of a file "
            "already there.",
            f"The record is stored as {store.uri_prefix}{record_name}.",
        ),
        (),
        None,
    )


def _name_below_run_folder(run_id: str, key: str) -> str:
    """``key``, a storage key the contract built (``<run id>/<hex digest>/<path>``), without its run folder. The
    storage's prefix already ends with the run folder."""
    return key.removeprefix(f"{run_id}/")


def _hex(named: str) -> str:
    return named.removeprefix(DIGEST_PREFIX)
