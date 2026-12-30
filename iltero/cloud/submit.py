"""Uploading what a stage wrote to the server that opened the run: results, resource identities and the record.

After a stage of a run the server opened has written its record, ``--upload`` sends, with the run token:

1. for a change whose activity owes it, at post-deploy, the unit's resource identities document.
   At post-verify, the resource identities document of the second reading of
   the deployed resources. It does not replace the post-deploy one;
2. the unit's record, which now holds this stage. When the stage sends files, the record goes in one request with
   them, each checked against the record's list of files first. They are the files it read scanner reports with, or
   an image build's index and the files of its vulnerability scans. A file larger than the server accepts is left
   out, and the upload ends with an error that names it;
3. the stage's check results, in batches small enough for the server to read.

What is sent is exactly what the record holds: the CLI refuses to send
bytes that differ from the record's. Each answer is checked against the
exact bytes sent, and kept as a receipt under the stage's directory, so the
record can be matched with what the server kept. A result the server
refused, or an answer that is not for what was sent, stops the upload and
says why. When the same pipeline attempt also sent the server a different
record of the stage, or a different resource identities document of the
deployment, the CLI goes on with the upload and then ends it with an error.
Sending the same thing again is safe.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.document_names import DocumentName
from pydantic import BaseModel, ValidationError

from iltero.assurance.car.change import iac_change
from iltero.assurance.car.record_package import read_record
from iltero.assurance.context.subjects import named_in
from iltero.assurance.iac.identity_extract import resource_identities_document
from iltero.assurance.run.explain import plural, stage_word
from iltero.assurance.run.layout import OutLayout
from iltero.cloud.credentials import RunToken
from iltero.cloud.evaluation_files import refuse_files_of_evaluations
from iltero.cloud.event_batches import batches
from iltero.cloud.identities_read_back import identities_read_back
from iltero.cloud.models.ingest import (
    EVENTS_BATCH_KIND,
    AssuranceEventBatch,
    RecordSubmissionOutcome,
    SubmissionOutcome,
    check_answers,
    document_digest,
)
from iltero.cloud.multipart import MultipartBody
from iltero.cloud.record_files import (
    ListedFile,
    check_file_answers,
    check_record_size,
    listed_files,
    record_with_files,
    strongest,
)
from iltero.cloud.refusals import INTEGRITY_REFUSALS, NOT_STORED_REFUSALS
from iltero.cloud.route import Route
from iltero.cloud.session import ServerLink
from iltero.cloud.transport import Exchange, Transport
from iltero.cloud.transport_errors import NotStoredError, ServerDefectError
from iltero.cloud.upload_routes import (
    UPLOAD_EVENTS,
    UPLOAD_RECORD,
    UPLOAD_RESOURCE_IDENTITIES,
)
from iltero.core.exceptions import IlteroError, IntegrityError, RecordNotSavedError, contract_problems
from iltero.core.exit_codes import ExitCode, highest
from iltero.core.fs import atomic_write_private, ensure_output_dir, read_capped

# Where a stage keeps the server's answers to its uploads, one file per answer, under the stage's directory.
RECEIPTS_DIR: Final = "uploads"
# The largest record the CLI reads back to compare with what it sends.
_RECORD_CAP: Final = 64 * 1024 * 1024

# The document that lists a unit's deployed resources by their cloud ids, as the contract names it.
RESOURCE_IDENTITIES: Final[DocumentName] = "resource_identities"


@dataclass(frozen=True)
class UploadReport:
    """What the upload did: the code it adds to the stage's, what it did, and what needs a person's attention."""

    exit_code: ExitCode
    lines: tuple[str, ...]
    warnings: tuple[str, ...]
    # What went wrong, said on stderr as an error. ``None`` when nothing did.
    error: str | None


@dataclass
class _Upload:
    """One stage's upload as it goes: where receipts go, which attempt this is, and what to report."""

    transport: Transport
    token: RunToken
    receipts: Path
    attempt: int | None
    lines: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # The files the CLI left out of the record's request because they are larger than the server accepts.
    left_out: list[ListedFile] = field(default_factory=list)
    # How many evaluation results the stage has, and how many the server has answered.
    results_to_send: int = 0
    results_sent: int = 0
    # How many evaluation results differ from the ones an earlier attempt sent.
    sent_again: int = 0
    # One sentence for each document the server keeps another version of, which ends the upload with an error.
    different: list[str] = field(default_factory=list)

    def report(self, code: ExitCode = ExitCode.OK, error: str | None = None) -> UploadReport:
        """Build the report of an upload that ended with ``code`` and ``error``. When the server keeps another version
        of a document, the report says so, and its code is at least 7."""
        if self.different:
            code = highest([code, ExitCode.RECORD_NOT_SAVED])
            advice = "Find out what sent it before you rely on the records of this run."
            error = " ".join([*self.different, advice, *([error] if error else [])])
        return UploadReport(code, tuple(self.lines), tuple(self.warnings), error)

    def left_out_words(self, *, stopped: bool = False) -> list[str]:
        """What to say about the files left out: nothing when none was. When the upload stopped, only which files were
        left out and why, because what else was sent is not known."""
        if not self.left_out:
            return []
        if stopped:
            return [
                f"The CLI left out {file.words}, because it is larger than the server accepts."
                for file in self.left_out
            ]
        many = len(self.left_out) > 1
        return [
            f"The server did not receive {', '.join(file.words for file in self.left_out)}, because "
            f"{'they are' if many else 'it is'} larger than the server accepts. The CLI sent the record and "
            f"everything else. The {'files stay' if many else 'file stays'} under --out."
        ]

    def send(
        self,
        route: Route[Any, SubmissionOutcome, RunToken, Any],
        body: BaseModel,
        names: Sequence[str],
        *,
        conflict_is_expected: bool = False,
    ) -> Counter[str]:
        """Send ``body``, keep the answer, check it against the bytes sent, and act on each result.

        ``names`` says what each document sent is, as a message names it. Returns how many results had each answer.
        ``conflict_is_expected`` says a conflict alone is no warning. A difference within this attempt still is one.
        """
        exchange = self.transport.exchange(route, self.token, body=body)
        sent = json.loads(exchange.sent)
        documents: Sequence[Mapping[str, Any]] = sent["events"] if route is UPLOAD_EVENTS else [sent]
        return self._answered(
            route,
            exchange,
            [document_digest(item) for item in documents],
            names,
            conflict_is_expected=conflict_is_expected,
        )

    def send_record_with_files(self, form: MultipartBody, record: bytes, files: Sequence[ListedFile], car: CAR) -> None:
        """Send the record and its ``files`` as ``form``, keep the answer, and check it against the bytes sent, as
        ``send`` does, and against the files.

        When both the record and the files are answered wrongly, the problem that wins under the exit codes'
        precedence stops the upload.
        """
        exchange = self.transport.exchange(UPLOAD_RECORD, self.token, form=form)
        answer = exchange.answer
        if not isinstance(answer, RecordSubmissionOutcome):
            raise ServerDefectError(f"While {UPLOAD_RECORD.purpose}, the server did not answer for the files sent.")
        problems: list[IlteroError] = []
        try:
            self._answered(
                UPLOAD_RECORD,
                exchange,
                [document_digest(car.model_dump(mode="json", by_alias=True))],
                ["the record"],
                conflict_is_expected=False,
            )
            self.lines.append(f"Sent the unit's record with {plural(sum(f.sent for f in files), 'file', 'files')}.")
        except IlteroError as exc:
            problems.append(exc)
        problems += check_file_answers(answer, record, files)
        if problems:
            raise strongest(problems)
        # When the server already keeps another record of the build, the line would be about a record it does not go by.
        keeps_another = any(
            result.outcome == "conflict" or result.different_content_kept_in_this_attempt for result in answer.results
        )
        if answer.image_index_outcome is not None and not keeps_another:
            self.lines.append("The server found that the image index matches the record.")

    def _answered(
        self,
        route: Route[Any, SubmissionOutcome, RunToken, Any],
        exchange: Exchange[SubmissionOutcome],
        digests: Sequence[str],
        names: Sequence[str],
        *,
        conflict_is_expected: bool,
    ) -> Counter[str]:
        """Keep the answer, check it against the bytes sent and the ``digests`` of what they hold, and act on each
        result."""
        answer = exchange.answer
        atomic_write_private(
            ensure_output_dir(self.receipts) / f"{answer.submission_id}.json",
            canonical_bytes({"route": route.name, **answer.model_dump(mode="json", by_alias=True)}),
            durable=True,
        )
        try:
            check_answers(exchange.sent, digests, answer)
        except ValueError as exc:
            raise ServerDefectError(
                f"While {route.purpose}, the server's answer does not match what the CLI sent: {exc}."
            ) from exc
        counts: Counter[str] = Counter()
        for result, name in zip(answer.results, names, strict=True):
            counts[result.outcome] += 1
            if result.outcome == "invalid":
                raise ServerDefectError(f"While {route.purpose}, the server rejected {name} as not valid.")
            why = INTEGRITY_REFUSALS.get(result.reason or "") if result.outcome == "rejected" else None
            if why is not None:
                raise IntegrityError(f"While {route.purpose}, the server refused {name} ({result.reason}). {why}")
            if result.outcome == "rejected":
                why, todo = NOT_STORED_REFUSALS.get(result.reason or "", ("", ""))
                refused = f"While {route.purpose}, the server refused {name} ({result.reason})."
                raise NotStoredError(" ".join(part for part in (refused, why, todo) if part))
            in_attempt = bool(result.different_content_kept_in_this_attempt)
            different = in_attempt or (result.outcome == "conflict" and not self.rerun and not conflict_is_expected)
            sender = "attempt" if in_attempt else "run"
            deployed = route is UPLOAD_RESOURCE_IDENTITIES and in_attempt and not conflict_is_expected
            if deployed or (different and route is UPLOAD_RECORD):
                # Said when the upload ends, so that the CLI still sends the rest.
                self.different.append(f"This {sender} also sent the server a different version of {name}.")
            elif different:
                self.warnings.append(f"The server already keeps a different result for {name} from this {sender}.")
            elif result.outcome == "conflict" and route is UPLOAD_EVENTS:
                self.sent_again += 1
        return counts

    @property
    def rerun(self) -> bool:
        """Whether the job is a re-run, which sends again what an earlier attempt sent."""
        return self.attempt is not None and self.attempt > 1


def upload(server: ServerLink, environ: Mapping[str, str], *, out_dir: Path, unit: str, stage: Stage) -> UploadReport:
    """Upload what ``stage`` wrote for ``unit`` under ``out_dir``, with the run token of the server that opened it."""
    with Transport(server.api_url, environ, sleep=time.sleep) as transport:
        return upload_stage(
            transport,
            server.token,
            out_dir=out_dir,
            unit=unit,
            stage=stage,
            run_id=server.run_id,
            attempt=server.attempt,
            reply_digest=server.reply_digest,
        )


def upload_stage(
    transport: Transport,
    token: RunToken,
    *,
    out_dir: Path,
    unit: str,
    stage: Stage,
    run_id: str,
    attempt: int | None,
    reply_digest: str | None,
) -> UploadReport:
    """Upload what ``stage`` wrote for ``unit``, in the run ``run_id``. A failure is reported with its code, never
    raised.

    ``reply_digest`` names the server's reply the stage's checks read, so the server can match them with the
    reply it served. It is ``None`` at a stage that reads nothing from the server's reply.
    """
    layout = OutLayout(out_dir, unit)
    job = _Upload(transport, token, layout.stage_dir(stage) / RECEIPTS_DIR, attempt)
    try:
        car, document = read_record(layout.car_file)
        if canonical_bytes(car.model_dump(mode="json", by_alias=True)) != read_capped(layout.car_file, _RECORD_CAP):
            raise IntegrityError(
                f"{layout.car_file}: The bytes of this file are not the standard form of the record in it, "
                f"so the CLI did not send it."
            )
        if car.run.opened_by != "server":
            raise IntegrityError(f"{layout.car_file}: The record is of a local run, not of a run the server opened.")
        if car.run.id != run_id:
            raise IntegrityError(
                f"{layout.car_file}: The record is of run {car.run.id}, not of this job's run {run_id}."
            )
        latest = max(car.stages, key=list(Stage).index, default=None)
        if latest != stage:
            raise IntegrityError(
                f"{layout.car_file}: The record is of stage {stage_word(latest.value) if latest else 'none'}, "
                f"not of this job's stage {stage_word(stage.value)}."
            )
        if car.unit != unit:
            raise IntegrityError(f"{layout.car_file}: The record is of unit {car.unit}, not of this job's unit {unit}.")
        refuse_files_of_evaluations(car)
        files = listed_files(car, stage)
        _refuse_files_not_listed(car, stage, files)
        record = canonical_bytes(car.model_dump(mode="json", by_alias=True))
        check_record_size(record)
        # Only a record whose activity owes a resource identities document after the deployment names deployed
        # resources, and it sends one at both stages after the deployment. An image deployment names none.
        if RESOURCE_IDENTITIES in ACTIVITIES[car.change.activity].required_documents.get(Stage.POST_DEPLOY, ()):
            _send_identities(job, layout, car, stage)
        _send_record(job, car, stage, record, files, out_dir)
        events = [event for event in document["events"] if event["evaluation"]["stage"] == stage.value]
        counts: Counter[str] = Counter()
        job.results_to_send = len(events)
        for batch in batches(events):
            body = AssuranceEventBatch.model_validate(
                {
                    "apiVersion": API_VERSION,
                    "kind": EVENTS_BATCH_KIND,
                    "run_id": car.run.id,
                    "stage": stage.value,
                    "unit": unit,
                    "reply_digest": reply_digest,
                    "events": batch,
                }
            )
            if [canonical_bytes(e) for e in body.model_dump(mode="json", by_alias=True)["events"]] != [
                canonical_bytes(e) for e in batch
            ]:
                raise IntegrityError(
                    "The CLI did not send an evaluation result, because its standard form differs from the one in "
                    "the record."
                )
            counts += job.send(UPLOAD_EVENTS, body, [_named(event) for event in batch])
            job.results_sent += len(batch)
        job.lines.append(
            f"Sent {plural(len(events), 'evaluation result', 'evaluation results')} "
            f"of the {stage_word(stage.value)} stage: {_counted(counts)}."
        )
        if job.sent_again:
            job.lines.append(
                f"{plural(job.sent_again, 'result was', 'results were')} sent again from attempt {attempt}. "
                "Both are kept."
            )
    except IlteroError as exc:
        if job.results_sent < job.results_to_send:
            job.lines.append(
                f"Sent {job.results_sent} of {job.results_to_send} evaluation results before the upload stopped."
            )
        code = highest([exc.code, ExitCode.RECORD_NOT_SAVED]) if job.left_out else exc.code
        stopped = f"The upload stopped. {exc.message}"
        return job.report(code, " ".join([stopped, *job.left_out_words(stopped=True)]))
    except ValidationError as exc:
        stopped = (
            f"The CLI stopped the upload: a document to send does not match the record format. {contract_problems(exc)}"
        )
        return job.report(ExitCode.INTEGRITY_FAILED, stopped)
    if job.left_out:
        return job.report(ExitCode.RECORD_NOT_SAVED, job.left_out_words()[0])
    return job.report()


def _send_record(
    job: _Upload,
    car: CAR,
    stage: Stage,
    record: bytes,
    files: Sequence[ListedFile],
    out_dir: Path,
) -> None:
    """Send the unit's record, with the files its stage sends in the same request.

    A record whose stage sends no file is sent as its JSON. Otherwise it is one multipart body.
    """
    if files:
        # The files left out are known now, whatever the server answers, so that no later stop can lose them.
        job.left_out += [file for file in files if not file.sent]
        job.send_record_with_files(record_with_files(car, stage, record, files, out_dir), record, files, car)
    else:
        job.send(UPLOAD_RECORD, car, ["the record"])
        job.lines.append("Sent the unit's record.")


def _send_identities(job: _Upload, layout: OutLayout, car: CAR, stage: Stage) -> None:
    """Send the unit's resource identities document at post-deploy, and the one read back at post-verify."""
    unit = layout.unit
    identity = iac_change(car).identity if stage is Stage.POST_DEPLOY else None
    if identity is not None:
        job.send(
            UPLOAD_RESOURCE_IDENTITIES,
            resource_identities_document(identity, unit),
            ["the resource identities document"],
        )
        job.lines.append("Sent the unit's resource identities document.")
    elif stage is Stage.POST_DEPLOY:
        job.lines.append("Sent no resource identities document: the record names no identities.")
    elif stage is Stage.POST_VERIFY:
        answered = job.send(
            UPLOAD_RESOURCE_IDENTITIES,
            identities_read_back(layout, car),
            ["the resource identities document read back"],
            conflict_is_expected=True,
        )
        job.lines.append("Sent the resource identities document the second reading of the deployed resources holds.")
        if answered["conflict"]:
            job.lines.append(
                "The server keeps it beside the deployment's resource identities document, and does not replace that."
            )


def _refuse_files_not_listed(car: CAR, stage: Stage, listed: Sequence[ListedFile]) -> None:
    """Refuse a stage whose record names a file it owes the server that is not among the files the CLI sends (exit 7).
    Called before anything is sent, so the server never holds part of a stage this CLI cannot finish."""
    named = ACTIVITIES[car.change.activity].named_documents(car).get(stage, {})
    with_the_record = {file.ref.ref_id for file in listed}
    for document, ref_ids in named.items():
        if not with_the_record.issuperset(ref_ids):
            raise RecordNotSavedError(
                f"The {stage_word(stage.value)} stage sends its {document.replace('_', ' ')} together with its "
                "record, and this CLI cannot send that file. Nothing was sent."
            )


def _named(event: Mapping[str, Any]) -> str:
    """An evaluation result as a message names it: by its assertion, and its subject when it has one."""
    assertion, subject = event["assertion"]["id"], named_in(event["subject"])
    return f"the assertion {assertion} on {subject}" if subject else f"the assertion {assertion}"


def _counted(counts: Counter[str]) -> str:
    """How many results had each answer, in words."""
    return ", ".join(f"{count} {outcome}" for outcome, count in sorted(counts.items())) or "none"
