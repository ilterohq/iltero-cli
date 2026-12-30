"""What ``storage fetch`` prints: each file's outcome, the source and the counts, as text or as one JSON document.

The output says only that fetched bytes match the digests the input names.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.car.audit_package.package_files import time_text
from iltero.assurance.car.audit_package.render_signer import (
    checked_by_json,
    checked_by_sentence,
    package_signer,
    signer_json,
    statement_signer,
)
from iltero.assurance.car.audit_package.signing_keys_report import signing_keys_file_json
from iltero.assurance.car.report.display import compliance_sentence, kept_file_storage_not_attested_note
from iltero.assurance.car.signer import reported, signing_keys_file_line, signing_keys_file_notes
from iltero.assurance.car.storage_fetch.fetch import (
    FileResult,
    Latest,
    Outcome,
    VersionSeen,
    exit_code_of,
    limit_bytes,
    readable_size,
)
from iltero.assurance.car.storage_fetch.inputs import FetchedRun, FetchInput
from iltero.core.console import print_info, print_json, print_styled

PACKAGE_PROVES: Final = "A fetched file has the digest the audit package's runs name. This shows nothing more."
RECORD_PROVES: Final = "A fetched file has the digest the record names. This shows nothing more."
RECORD_LOCATION_NOTE: Final = "No signed document names the location that was read."
PACKAGE_LOCATION_NOTE: Final = (
    f"{RECORD_LOCATION_NOTE} What a run statement says of the run's storage is not about this location."
)
NOT_LISTED_NOTE: Final = (
    "Files cited only by records the package does not hold are not listed, nor are refused documents whose path is "
    "not known. Run `iltero audit package` to check whether the package's runs are complete."
)
STORED_NOTE: Final = "A run statement does not say which files were stored."
LIMIT_NOTE: Final = (
    "The size limit of {limit} was reached, so the remaining files were not looked at. Exit 5 does not rule out "
    "files that differ."
)
NO_RUNS_NOTE: Final = "The audit package has no runs, so there was nothing to fetch."
CHECK_LOCATION_NOTE: Final = "No file was found. Check that --from is the folder above the run folders."
UNSIGNED_NOTE: Final = "The audit package is not signed, so its list of files is not the server's word."
_WORDS: Final = {
    Outcome.FETCHED: "fetched",
    Outcome.MISSING: "not in storage",
    Outcome.DIFFERS: "differs, not written",
    Outcome.TOO_LARGE: "too large, not written",
    Outcome.NOT_READ: "not read",
    Outcome.NOT_WRITTEN: "not written",
    Outcome.LIMIT_REACHED: "not fetched, size limit reached",
}
_LATEST_WORDS: Final = {
    Latest.DIFFERS: "the latest version differs",
    Latest.DELETED: "the latest version is a deletion",
}


@dataclass(frozen=True)
class Summary:
    """What one fetch did: where it read, what named the files, and what became of each."""

    provider: str
    location: str
    out: Path
    input_path: str
    named: FetchInput
    results: Sequence[FileResult]
    checked_at: datetime
    # The signing keys file the command was given, or ``None``.
    signing_keys_file: SigningKeysFile | None

    @property
    def file_notes(self) -> list[str]:
        if self.of_record:
            return []
        return signing_keys_file_notes(
            reported(self.signing_keys_file),
            checked_at=time_text(self.checked_at),
            signed_at=self.named.signed_at,
            signature_verified=self.signature_verified,
        )

    @property
    def signature_verified(self) -> bool:
        """Whether a signature verified, so the output names the signing keys file with its signer."""
        return self.named.signer is not None or bool(self.named.runs)

    @property
    def of_record(self) -> bool:
        return self.named.signed is None

    @property
    def counts(self) -> dict[str, int]:
        counted = Counter(result.outcome for result in self.results)
        return {outcome.value: counted[outcome] for outcome in Outcome}

    def latest_count(self, latest: Latest) -> int:
        return sum(result.latest is latest for result in self.results)

    @property
    def nothing_to_fetch(self) -> str | None:
        return NO_RUNS_NOTE if not self.of_record and not self.named.runs else None

    @property
    def check_location(self) -> str | None:
        """Said when no file was found at all. A deletion marker shows the location did hold the file."""
        missing = all(r.outcome is Outcome.MISSING and r.latest is not Latest.DELETED for r in self.results)
        return CHECK_LOCATION_NOTE if self.results and missing else None

    @property
    def files_not_as_named(self) -> int:
        return self.counts[Outcome.DIFFERS] + self.counts[Outcome.TOO_LARGE]

    @property
    def limit_note(self) -> str | None:
        reached = self.counts[Outcome.LIMIT_REACHED]
        return LIMIT_NOTE.format(limit=readable_size(limit_bytes())) if reached else None

    @property
    def location_note(self) -> str | None:
        if self.nothing_to_fetch is not None:
            return None
        return RECORD_LOCATION_NOTE if self.of_record else PACKAGE_LOCATION_NOTE

    @property
    def stored_note(self) -> str | None:
        return STORED_NOTE if self.named.runs else None


def _signed_by(summary: Summary) -> dict[str, Any] | None:
    signer = summary.named.signer
    return None if signer is None else signer_json(signer, package_signer(signer))


def _run_json(run: FetchedRun) -> dict[str, Any]:
    return {
        "run_id": run.run_id,
        "statement_digest": run.statement_digest,
        "signed_by": signer_json(run.signer, statement_signer(run.signer)),
        "kept_file_storage_when_opened": run.storage.model_dump(mode="json"),
    }


def _version_json(seen: VersionSeen | None) -> dict[str, Any] | None:
    if seen is None:
        return None
    return {"version_id": seen.version_id, "digest": seen.digest, "size": seen.size, "over_cap": seen.over_cap}


def _file_json(result: FileResult) -> dict[str, Any]:
    return {
        "key": result.file.key,
        "digest": result.file.digest,
        "expected_as": sorted(result.file.expected_as),
        "named_sizes": sorted(result.file.sizes),
        "cap": result.file.cap,
        "outcome": result.outcome.value,
        "size": result.size,
        "version_id": result.version_id,
        "latest": None if result.latest is None else result.latest.value,
        "latest_version": _version_json(result.latest_version),
        "rejected_version": _version_json(result.rejected_version),
        "reason": result.reason,
    }


def render_json(summary: Summary) -> None:
    record = summary.of_record
    print_json(
        {
            "source": {"provider": summary.provider, "location": summary.location},
            "location_note": summary.location_note,
            "signing_keys_file": signing_keys_file_json(summary.signing_keys_file),
            "signing_keys_file_notes": summary.file_notes,
            "out": str(summary.out),
            "input": {
                "kind": "record" if record else "package",
                "path": summary.input_path,
                "signed": summary.named.signed,
                "record_digest": summary.named.digest if record else None,
                "statement_digest": None if record else summary.named.digest,
                "signed_by": _signed_by(summary),
            },
            "runs": [_run_json(run) for run in summary.named.runs],
            "files": [_file_json(result) for result in summary.results],
            "counts": summary.counts,
            "latest_versions": {
                "differs": summary.latest_count(Latest.DIFFERS),
                "deleted": summary.latest_count(Latest.DELETED),
            },
            "files_not_as_named": summary.files_not_as_named,
            "size_limit": {
                "limit_bytes": limit_bytes(),
                "reached": summary.limit_note is not None,
                "note": summary.limit_note,
            },
            "stored_note": summary.stored_note,
            "not_listed": None if record else NOT_LISTED_NOTE,
            "exit_code": int(exit_code_of(summary.results)),
            "shows_only": RECORD_PROVES if record else PACKAGE_PROVES,
            "compliance": compliance_sentence(),
            "checked_by": checked_by_json(summary.checked_at),
        }
    )


def _bytes(count: int | None) -> str:
    return "1 byte" if count == 1 else f"{count} bytes"


def _version_line(name: str, seen: VersionSeen, cap: int) -> str:
    named = name if seen.version_id is None else f"{name} {seen.version_id}"
    if seen.over_cap:
        return f"{named}: larger than {_bytes(cap)}"
    if seen.digest is None:
        return f"{named}: {_bytes(seen.size)}, not read"
    return f"{named}: {_bytes(seen.size)} with digest {seen.digest}"


def _size_line(result: FileResult) -> str:
    sizes = " and ".join(_bytes(size) for size in sorted(result.file.sizes))
    named = f"the input names {sizes}" if sizes else "the input names no size"
    return f"{named}, and the CLI reads at most {_bytes(result.file.cap)} for this file"


def _details(result: FileResult) -> list[str]:
    """The lines under a file's outcome. Each is short, so none is cut."""
    expected = ", ".join(why.replace("_", " ") for why in sorted(result.file.expected_as))
    details = [f"expected as: {expected}"]
    if result.version_id is not None:
        details.append(f"version {result.version_id}")
    if result.latest is not None:
        details.append(_LATEST_WORDS[result.latest])
    if result.latest_version is not None:
        details.append(_version_line("latest version", result.latest_version, result.file.cap))
    if result.rejected_version is not None:
        details.append(_version_line("a version that is not this file", result.rejected_version, result.file.cap))
    over_cap = result.latest_version is not None and result.latest_version.over_cap
    if result.outcome in (Outcome.DIFFERS, Outcome.TOO_LARGE) or over_cap:
        details.append(_size_line(result))
    if result.reason is not None:
        details.append(result.reason)
    return details


def _files(count: int, one: str, many: str) -> str:
    return f"{count} file {one}" if count == 1 else f"{count} files {many}"


def _closing_lines(summary: Summary) -> list[str]:
    if summary.nothing_to_fetch is not None:
        return [summary.nothing_to_fetch]
    counted = "; ".join(f"{count} {_WORDS[Outcome(name)]}" for name, count in summary.counts.items() if count)
    total = len(summary.results)
    first = f"{total} {'file' if total == 1 else 'files'}: {counted or 'none named'}."
    if summary.counts[Outcome.FETCHED]:
        first = f"{first} Written to {summary.out}"
    lines = [first]
    if others := summary.files_not_as_named:
        lines.append(
            _files(
                others, "in storage is not the file the input names.", "in storage are not the files the input names."
            )
        )
    if summary.limit_note is not None:
        lines.append(summary.limit_note)
    if differs := summary.latest_count(Latest.DIFFERS):
        lines.append(_files(differs, "has a latest version that differs.", "have a latest version that differs."))
    if deleted := summary.latest_count(Latest.DELETED):
        lines.append(
            _files(deleted, "has a latest version that is a deletion.", "have a latest version that is a deletion.")
        )
    if summary.check_location is not None:
        lines.append(summary.check_location)
    return lines


def render_text(summary: Summary) -> None:
    record = summary.of_record
    if summary.location_note is not None:
        print_info(f"Read from {summary.provider} storage at {summary.location}")
        print_info(summary.location_note)
    print_info(f"{'Record' if record else 'Audit package statement'} digest: {summary.named.digest}")
    if summary.named.signer is not None:
        print_styled(package_signer(summary.named.signer), indent=2)
    for run in summary.named.runs:
        print_info(f"Run {run.run_id}: statement digest {run.statement_digest}")
        print_styled(statement_signer(run.signer), indent=2)
        note = kept_file_storage_not_attested_note(run.storage.state, run.storage.problem)
        if note is not None:
            print_styled(note, indent=2)
    if record and summary.signing_keys_file is not None:
        # A record is fetched by the digests it names. No signature is checked, so the file takes no part.
        print_info("Signing keys file: given, not used")
    elif not summary.signature_verified:
        print_styled(signing_keys_file_line(reported(summary.signing_keys_file)), indent=2)
    for note in summary.file_notes:
        print_styled(note, indent=2)
    for result in summary.results:
        print_styled(f"{_WORDS[result.outcome]}: {result.file.key}", indent=2)
        for detail in _details(result):
            print_styled(detail, indent=4)
    for line in _closing_lines(summary):
        print_info(line)
    if not record:
        print_info(NOT_LISTED_NOTE)
    if summary.stored_note is not None:
        print_info(summary.stored_note)
    if summary.named.signed is False:
        print_info(UNSIGNED_NOTE)
    print_info(RECORD_PROVES if record else PACKAGE_PROVES)
    print_info(compliance_sentence())
    print_info(checked_by_sentence(summary.checked_at))
