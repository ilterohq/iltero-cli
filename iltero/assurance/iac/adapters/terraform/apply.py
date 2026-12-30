"""Read ``terraform apply -json`` output into what the apply did to each resource.

The log is one JSON message per line. Terraform first lists every change it
plans (``planned_change``), then reports each operation as it starts
(``apply_start``) and ends (``apply_complete`` or ``apply_errored``). When
the apply ran to its end, the log ends with the counts (``change_summary``).
When it stopped, the log ends with its error diagnostics instead. So a log
that holds both is refused, and so is a log with an operation after an
error. A log with neither was cut short. A replacement is two operations on
one address: a delete and a create.

Each planned change calls for a set of operations, and this adapter holds
the log to it: an operation the plan did not call for, one that ends
without having started, or one that starts twice, is refused. What it keeps
per resource is the planned action and the operations it saw start,
complete and fail; which of those a change needed is decided with the
applied plan in hand, because the log writes one word, ``replace``, for a
replacement that deletes its old object and for one that only forgets it.
The counts Terraform reports must match the operations that completed, and
the time of the first and last operation is kept as the log wrote it.

A rename, an import or a resource taken out of management runs no
operation: the real logs show no planned change at all for a rename or a
pure import, and a planned change with no operation for a resource taken
out of management (``remove``). The log's words are mapped to the
contract's once (``CONTRACT_ACTIONS``). A data source read during the apply
is an operation but not a change: it is skipped, and a read that fails
leaves its diagnostic.

An address can hold old copies that a replacement set aside (deposed
objects), and Terraform plans a delete for each one at that address. The
log does not tell those deletes apart, so at such an address the deletes
are counted (``apply_hooks.py``), and the applied plan settles
which object each was for.

What is kept is this reading, not the log: an operation's messages carry a
resource's id and the outputs carry values. A diagnostic keeps its severity,
summary and address, never its detail or the configuration it quotes. The
summary is a provider's own words and can still name a resource, so the
reading is stored through redaction like any tool output. Only the messages
read here are checked, and only those Terraform marks as its own
(``terraform.ui``); a line that is not JSON is counted, not guessed at, as
noise or as a damaged message of Terraform's.
"""

from __future__ import annotations

import heapq
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import digest, rfc3339_milliseconds
from iltero_schemas.models.common.assertion import CONTROL_CHARACTERS
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH, MAX_RESOURCES
from iltero_schemas.models.iac.deployment import ApplyTiming
from iltero_schemas.models.iac.tools.terraform import TerraformApplySummary

from iltero.assurance.adapters._io import check_shape, mapping, text, usable_version
from iltero.assurance.iac.adapters.terraform.apply_hooks import DELETE, LoggedChange, ResourceHooks, object_id
from iltero.assurance.iac.adapters.terraform.name import TOOL_NAME
from iltero.assurance.iac.readings import ApplyReading, Diagnostic
from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import read_capped
from iltero.core.strict_json import DuplicateKeyError, strict_loads

# An apply of a few thousand resources writes a few megabytes of log.
MAX_APPLY_LOG_BYTES = 32 * 1024 * 1024
# A handful of messages per resource: far more lines than the largest real apply writes.
MAX_APPLY_LOG_LINES = 1_000_000
# Diagnostics kept in the reading; past it the reading says how many more there were.
MAX_DIAGNOSTICS = 1_000
# The machine-readable UI format versions this adapter reads (major version 1).
SUPPORTED_UI_MAJOR = "1"
# Every action a planned change may name.
PLANNED_ACTIONS = frozenset({"noop", "create", "read", "update", "replace", "delete", "move", "remove", "import"})
# Terraform's own shape for a message's time: a date, a time, an optional fraction and an offset.
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})"
)
# The years an apply can plausibly have run in; any other is a clock or a file that cannot be trusted at all.
_YEARS = range(2000, 9999)
# A data source read during the apply: an operation, but not a change to anything.
READ = "read"
HOOKS = frozenset({"apply_start", "apply_complete", "apply_errored"})
SEVERITIES = frozenset({"error", "warning"})
# ``change_summary.operation`` of a log that changed something; a plan's log says ``plan``.
APPLY_OPERATIONS = frozenset({"apply", "destroy"})
# Terraform's count names, the contract's word for each, and the operation it counts (an import has none).
SUMMARY_COUNTS: dict[str, tuple[str, str | None]] = {
    "add": ("added", "create"),
    "change": ("changed", "update"),
    "import": ("imported", None),
    "remove": ("removed", "delete"),
}
# The messages this adapter reads; every other kind is skipped unread.
READ_TYPES = frozenset({"version", "planned_change", "change_summary", "diagnostic", *HOOKS})
# Terraform marks every message it writes for the person running it with this module; its debug log
# (``TF_LOG=JSON``) and anything else mixed into the file do not carry it.
UI_MODULE = "terraform.ui"
# What an unreadable line still shows when it was one of Terraform's messages: its module anywhere in it. A
# last line cut before the module still starts the way every message does, and its debug log's lines do too,
# so that start counts only on the last line, where a stopped job cuts a message short.
_UI_MARK = b'"@module":"terraform.ui"'
_MESSAGE_START = b'{"@level"'


def _damaged(unreadable: list[tuple[int, bytes]], last: int) -> int:
    """How many unreadable lines were Terraform's own messages, cut or broken."""
    return sum(
        1 for number, line in unreadable if _UI_MARK in line or (number == last and line.startswith(_MESSAGE_START))
    )


def _address(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value or len(value) > ADDRESS_MAX_LENGTH or CONTROL_CHARACTERS.search(value):
        raise InvalidInputError(f"{what}: This is not a resource address.")
    return value


def _lines(data: bytes, path: Path) -> Iterator[tuple[int, bytes]]:
    """Each line and its number, split at newlines only: Terraform escapes every other line break it writes."""
    start, number = 0, 0
    while start < len(data):
        end = data.find(b"\n", start)
        end = len(data) if end == -1 else end
        number += 1
        if number > MAX_APPLY_LOG_LINES:
            raise InvalidInputError(f"{path}: The log has more than {MAX_APPLY_LOG_LINES} lines.")
        yield number, data[start:end]
        start = end + 1


def _message(line: bytes, what: str) -> dict[str, Any] | None:
    """The line as a message this adapter reads, or ``None`` for one it skips; ``ValueError`` when it is not JSON."""
    try:
        message = strict_loads(line)
    except UnicodeDecodeError as exc:
        raise InvalidInputError(f"{what}: The line is not UTF-8 text ({exc.reason}).") from exc
    except RecursionError as exc:
        raise InvalidInputError(f"{what}: The JSON is nested too deep.") from exc
    except DuplicateKeyError as exc:
        raise InvalidInputError(f"{what}: A key appears twice in one message.") from exc
    if not isinstance(message, dict) or message.get("@module") != UI_MODULE or message.get("type") not in READ_TYPES:
        return None
    check_shape(message, what)
    return message


def _named(message: dict[str, Any], section: str, what: str) -> tuple[str, str]:
    """The address a message is about and the action it names, both checked."""
    body = mapping(message.get(section), f"{what}.{section}")
    address = _address(mapping(body.get("resource"), f"{what}.{section}.resource").get("addr"), what)
    action = text(body, "action", f"{what}.{section}")
    if action is None:
        raise InvalidInputError(f"{what}.{section}.action: This value is missing.")
    return address, action


def _summary(message: dict[str, Any], what: str) -> dict[str, int]:
    changes = mapping(message.get("changes"), f"{what}.changes")
    if changes.get("operation") not in APPLY_OPERATIONS:
        raise InvalidInputError(
            f"{what}: This is the log of a plan, not of an apply. Give the output of `terraform apply -json`."
        )
    counts = {}
    for key, (word, _) in SUMMARY_COUNTS.items():
        value = changes.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise InvalidInputError(f"{what}.changes.{key}: This value is not a count.")
        counts[word] = value
    return counts


def _diagnostic(message: dict[str, Any], what: str) -> Diagnostic:
    body = mapping(message.get("diagnostic"), f"{what}.diagnostic")
    severity, summary = text(body, "severity", f"{what}.diagnostic"), text(body, "summary", f"{what}.diagnostic")
    if severity not in SEVERITIES or summary is None:
        raise InvalidInputError(f"{what}.diagnostic: This is not a diagnostic Terraform writes.")
    address = body.get("address")
    return Diagnostic(
        severity=severity,
        # The provider's own words, unchanged, so that redaction can find a secret in them.
        summary=summary,
        address=None if address is None else _address(address, f"{what}.diagnostic.address"),
    )


def _moment(message: dict[str, Any], what: str) -> datetime:
    """When Terraform wrote the message, in UTC; an operation without a time Terraform writes is refused."""
    value = message.get("@timestamp")
    try:
        if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
            raise ValueError
        moment = datetime.fromisoformat(value).astimezone(UTC)
    except (ValueError, OverflowError):
        raise InvalidInputError(f"{what}: This operation has no time in a form Terraform writes.") from None
    if moment.year not in _YEARS:
        raise InvalidInputError(f"{what}: This operation has a time at which no apply can have run.")
    return moment


def _version(message: dict[str, Any] | None, path: Path) -> str:
    """The Terraform version the log opens with; a log that does not open with one is not one this reads."""
    first = message or {}
    ui_version, terraform_version = first.get("ui"), first.get("terraform")
    if first.get("type") != "version" or not isinstance(ui_version, str) or not isinstance(terraform_version, str):
        raise InvalidInputError(
            f"{path}: The file does not open with Terraform's version message, so it is not a "
            "`terraform apply -json` log."
        )
    if ui_version.split(".")[0] != SUPPORTED_UI_MAJOR or not usable_version(ui_version):
        raise InvalidInputError(
            f"{path}: The log format version is not supported. The CLI requires major version {SUPPORTED_UI_MAJOR}."
        )
    if not usable_version(terraform_version):
        raise InvalidInputError(f"{path}: The Terraform version is not plain text.")
    return terraform_version


@dataclass(frozen=True)
class TerraformApplyDetail:
    """What only the Terraform reconciliation reads from an apply log, beside the changes every tool gives.

    A line that is not one of Terraform's messages is counted, never guessed at.
    ``noise_lines`` counts lines the pipeline mixed in, so nothing was lost.
    ``damaged_lines`` counts Terraform's own messages that were cut or broken.
    Then the changes may say less than happened, and the reconciliation acts on it.
    """

    # The counts Terraform reported. ``None`` when the log holds none: the apply did not run to its end.
    summary: TerraformApplySummary | None
    # The error diagnostics the log holds, the ones the reading drops included. Warnings are not counted.
    errors_reported: int
    noise_lines: int
    damaged_lines: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "summary": None if self.summary is None else self.summary.model_dump(mode="json"),
            "errors_reported": self.errors_reported,
            "noise_lines": self.noise_lines,
            "damaged_lines": self.damaged_lines,
        }


class _Reading:
    """The log so far: every planned change, what happened to it, the counts, the times and the diagnostics."""

    def __init__(self) -> None:
        self.resources: dict[str, ResourceHooks] = {}
        # Every planned change read, at every address.
        self.planned = 0
        self.summary: TerraformApplySummary | None = None
        self.diagnostics: list[Diagnostic] = []
        self.diagnostics_dropped = 0
        # Every error diagnostic, kept or dropped. A dropped warning never counts as an error.
        self.errors_reported = 0
        # When the operations still running started, earliest first, per address and operation. At an
        # address with several objects a delete starts more than once.
        self.running: dict[tuple[str, str], list[datetime]] = {}
        self.first_start: datetime | None = None
        self.moments: list[datetime] = []

    def read(self, message: dict[str, Any], what: str) -> None:
        kind = message["type"]
        if kind == "planned_change":
            self._planned_change(message, what)
        elif kind in HOOKS:
            self._operation(kind, message, what)
        elif kind == "change_summary":
            if self.summary is not None:
                raise InvalidInputError(f"{what}: The log has a second change summary.")
            self.summary = TerraformApplySummary(**_summary(message, what))
        elif kind == "diagnostic":
            kept = _diagnostic(message, what)
            self.errors_reported += kept.severity == "error"
            if len(self.diagnostics) < MAX_DIAGNOSTICS:
                self.diagnostics.append(kept)
            else:
                self.diagnostics_dropped += 1
        elif kind == "version":
            raise InvalidInputError(f"{what}: The log has a second version message.")
        else:
            raise AssertionError(f"a message kind this adapter reads but has no handler for: {kind}")

    def _planned_change(self, message: dict[str, Any], what: str) -> None:
        address, action = _named(message, "change", what)
        if action not in PLANNED_ACTIONS:
            raise InvalidInputError(f"{what}: This is not an action Terraform plans.")
        if action == READ:
            return
        if self.planned >= MAX_RESOURCES:
            raise InvalidInputError(f"{what}: The log has more than {MAX_RESOURCES} planned changes.")
        self.planned += 1
        if address in self.resources:
            self.resources[address].plan(action, what)
        else:
            self.resources[address] = ResourceHooks.planned(action)

    def _operation(self, kind: str, message: dict[str, Any], what: str) -> None:
        address, action = _named(message, "hook", what)
        if action == READ:
            return
        resource = self.resources.get(address)
        if resource is None or not resource.calls_for(action):
            raise InvalidInputError(f"{what}: The plan did not call for this operation.")
        if self.errors_reported:
            raise InvalidInputError(
                f"{what}: This operation comes after an error, but Terraform writes its errors last."
            )
        moment = _moment(message, what)
        self.moments.append(moment)
        if kind == "apply_start":
            resource.start(action, object_id(message["hook"], what), what)
            heapq.heappush(self.running.setdefault((address, action), []), moment)
            self.first_start = moment if self.first_start is None else min(self.first_start, moment)
            return
        resource.end(kind == "apply_complete", action, what)
        # Each end takes the earliest start still running: no end may come before the start it takes.
        if moment < heapq.heappop(self.running[(address, action)]):
            raise InvalidInputError(f"{what}: This operation ended before it started.")

    def changes(self, path: Path, *, lost: bool) -> tuple[LoggedChange, ...]:
        """Every planned change, sorted, once the counts Terraform reported are checked against the operations.

        Terraform reports its counts only when every change was made. So when
        the log lost messages and its counts survived, an operation it saw
        start and never saw end completed: its end was one of the lost lines.

        Terraform counts removed objects by address, so a deposed object's
        delete that shares an address with another change is not counted,
        and the log names that delete like any other. So the removed count
        may fall short of the deletes that completed, never exceed them. The
        exact range is checked once the applied plan says which object each
        delete was for.
        """
        if self.summary is not None and lost:
            for resource in self.resources.values():
                resource.ended_unseen()
        if self.summary is not None:
            reported = self.summary.model_dump()
            for word, operation in SUMMARY_COUNTS.values():
                if operation == DELETE:
                    done = sum(resource.delete_completes for resource in self.resources.values())
                    wrong = reported[word] > done
                else:
                    done = sum(operation in resource.completed for resource in self.resources.values())
                    wrong = operation is not None and reported[word] != done
                if wrong:
                    raise InvalidInputError(
                        f"{path}: The change summary's {word} count does not match what the log shows."
                    )
        return tuple(resource.logged(address) for address, resource in sorted(self.resources.items()))

    def timing(self) -> ApplyTiming | None:
        """From the first operation's start to the last message about any operation, as the log's clock wrote them."""
        if self.first_start is None:
            return None
        return ApplyTiming(
            started_at=rfc3339_milliseconds(self.first_start),
            ended_at=rfc3339_milliseconds(max(self.moments)),
            source="apply_log",
            trust="asserted",
        )


def load_apply_log(path: Path) -> ApplyReading:
    """Read an ``apply -json`` log; a file that is not one is an input error naming the file, never its content."""
    data = read_capped(path, MAX_APPLY_LOG_BYTES)
    reading = _Reading()
    terraform_version: str | None = None
    unreadable: list[tuple[int, bytes]] = []
    last = 0
    for number, line in _lines(data, path):
        if not line.strip():
            continue
        last = number
        what = f"{path}: line {number}"
        try:
            message = _message(line, what)
        except ValueError:
            unreadable.append((number, line.strip()))
            continue
        if terraform_version is None:
            terraform_version = _version(message, path)
        elif message is not None:
            reading.read(message, what)
    damaged = _damaged(unreadable, last)
    # Terraform ends a log with its counts when the apply ran to its end, and with its errors when it stopped.
    if reading.summary is not None and reading.errors_reported:
        raise InvalidInputError(
            f"{path}: The file holds both the counts of a finished apply and an error, so it is not the log of one "
            "apply."
        )
    return ApplyReading(
        tool=TOOL_NAME,
        tool_version=terraform_version or _version(None, path),
        changes=reading.changes(path, lost=damaged > 0),
        timing=reading.timing(),
        diagnostics=tuple(reading.diagnostics),
        diagnostics_dropped=reading.diagnostics_dropped,
        detail=TerraformApplyDetail(
            reading.summary,
            errors_reported=reading.errors_reported,
            noise_lines=len(unreadable) - damaged,
            damaged_lines=damaged,
        ),
        source_digest=digest(data),
    )
