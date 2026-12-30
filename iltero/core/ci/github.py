"""GitHub Actions as a CI provider.

This is the only core module that reads GitHub Actions variables. It maps a
GitHub event to the git ref the job runs for. On a pull request that is the
base branch, the branch the change will land in. A push, a release and a
manual run use the ref that triggered them. Any other event determines no
ref.

Whether the job runs for a pull request comes from the event that started it.
GitHub writes that event to a file. Any event about a pull request, such as a
review or a comment on one, names the pull request there.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from iltero.core.ci.protocol import CiOutputUnsetError, CiRef
from iltero.core.console import print_ci_line
from iltero.core.exceptions import InvalidInputError, SourceNotIdentifiedError
from iltero.core.fs import atomic_append_private, read_capped
from iltero.core.strict_json import DuplicateKeyError, strict_loads

_MARKER = "GITHUB_ACTIONS"
_RUN_ID = "GITHUB_RUN_ID"
_RUN_ATTEMPT = "GITHUB_RUN_ATTEMPT"
_EVENT_NAME = "GITHUB_EVENT_NAME"
_REF = "GITHUB_REF"
_BASE_REF = "GITHUB_BASE_REF"
_OUTPUT = "GITHUB_OUTPUT"
_REPOSITORY = "GITHUB_REPOSITORY"
_EVENT_PATH = "GITHUB_EVENT_PATH"
# The most of the event file the CLI reads. GitHub's events are far smaller.
MAX_EVENT_BYTES = 8 * 1024 * 1024
# The parts of an event about a workflow run or a check. Each lists the pull requests its commit belongs to.
_LISTING_PARTS = ("workflow_run", "check_run", "check_suite")
# GitHub always sets the event name. When it is missing, the CLI treats the job as a push.
_DEFAULT_EVENT = "push"
_PULL_REQUEST_EVENTS = frozenset({"pull_request", "pull_request_target"})
_TRIGGER_EVENTS = frozenset({"push", "release", "workflow_dispatch"})
_PULL_REQUEST_SOURCE = "pull_request_base"
_LINE_BREAKS = ("\r", "\n")
# The workflow command that tells the runner to hide a value in the job's log.
_MASK_COMMAND = "::add-mask::"
# How a workflow command's value is escaped, as GitHub's own toolkit does it. The runner undoes this
# before it hides the value, so the value it hides is exactly the one given.
_COMMAND_ESCAPES = (("%", "%25"), ("\r", "%0D"), ("\n", "%0A"))


class GitHubActions:
    """GitHub Actions, recognised by the variable it sets in every job."""

    name: str = "github_actions"
    cli_format: str = "github-actions"
    display_name: str = "GitHub Actions"
    output_target: str = f"${_OUTPUT}"
    counts_attempts: bool = True

    def detected(self, environ: Mapping[str, str]) -> bool:
        """Whether GitHub Actions runs the current process."""
        return bool(environ.get(_MARKER))

    def run_id(self, environ: Mapping[str, str]) -> str | None:
        """The workflow run's identifier."""
        return environ.get(_RUN_ID) or None

    def attempt(self, environ: Mapping[str, str]) -> int | None:
        """The workflow run's attempt: 1, then one more each time it is re-run."""
        value = environ.get(_RUN_ATTEMPT, "")
        return int(value) if value.isascii() and value.isdigit() else None

    def ref(self, environ: Mapping[str, str]) -> CiRef | None:
        """The base branch of a pull request, or the ref that triggered a push, a release or a manual run."""
        event = environ.get(_EVENT_NAME) or _DEFAULT_EVENT
        if event in _PULL_REQUEST_EVENTS:
            base = environ.get(_BASE_REF)
            return CiRef(base, _PULL_REQUEST_SOURCE, bare_type="branch") if base else None
        if event in _TRIGGER_EVENTS:
            ref = environ.get(_REF)
            return CiRef(ref, event, bare_type=None) if ref else None
        return None

    def repository(self, environ: Mapping[str, str]) -> str | None:
        """The repository the workflow runs in, as ``owner/name``."""
        return environ.get(_REPOSITORY) or None

    def pull_request(self, environ: Mapping[str, str]) -> str | None:
        """The number of the pull request the job was started for, or ``None`` when it was started for none.

        A job started by a push, even to a pull request's branch, was not started for a pull request.
        """
        event = _event(environ)
        found = event.get("pull_request")
        issue = event.get("issue")
        if found is None and isinstance(issue, dict) and issue.get("pull_request") is not None:
            # An issue that is a pull request carries a ``pull_request`` part. Its number is the pull request's.
            found = issue
        if found is None:
            found = _listed(event)
        if found is None:
            return None
        number = found.get("number") if isinstance(found, dict) else None
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            raise SourceNotIdentifiedError("The GitHub event is about a pull request but does not give its number.")
        return str(number)

    def started_by_pull_request(self, environ: Mapping[str, str]) -> bool:
        """Whether a ``pull_request`` or ``pull_request_target`` event started the job. A merge queue's is not one."""
        return environ.get(_EVENT_NAME) in _PULL_REQUEST_EVENTS

    def mask(self, value: str) -> None:
        """Print the workflow command that hides ``value`` in the job's log, with the value escaped."""
        for raw, escaped in _COMMAND_ESCAPES:
            value = value.replace(raw, escaped)
        print_ci_line(f"{_MASK_COMMAND}{value}")

    def check_output(self, environ: Mapping[str, str]) -> None:
        """Raise unless the step's output file variable is set."""
        if not environ.get(_OUTPUT):
            raise CiOutputUnsetError(f"{self.output_target} is not set.")

    def write_output(self, environ: Mapping[str, str], name: str, value: str) -> None:
        """Append ``name=value`` to the step's output file.

        The file holds one ``name=value`` per line. A line break inside either
        part would add a line of its own, so the CLI refuses it.
        """
        if any(char in part for part in (name, value) for char in _LINE_BREAKS):
            raise InvalidInputError(f"The CLI cannot write the job output {name!r}, because it contains a line break.")
        self.check_output(environ)
        atomic_append_private(Path(environ[_OUTPUT]), f"{name}={value}\n".encode())


def _event(environ: Mapping[str, str]) -> dict[str, object]:
    """The event that started the workflow, as GitHub wrote it to its event file."""
    path = environ.get(_EVENT_PATH)
    if not path:
        raise SourceNotIdentifiedError(
            f"${_EVENT_PATH} is not set, so the CLI cannot tell whether this is a pull request."
        )
    try:
        data = read_capped(Path(path), MAX_EVENT_BYTES)
    except (OSError, InvalidInputError):
        raise SourceNotIdentifiedError(
            f"The CLI cannot read the GitHub event file ${_EVENT_PATH}. "
            f"It must be a regular file of at most {MAX_EVENT_BYTES} bytes."
        ) from None
    try:
        event = strict_loads(data)
    except (ValueError, DuplicateKeyError, RecursionError):
        raise SourceNotIdentifiedError(f"The GitHub event file ${_EVENT_PATH} is not JSON the CLI accepts.") from None
    if not isinstance(event, dict):
        raise SourceNotIdentifiedError(f"The GitHub event file ${_EVENT_PATH} does not hold an event.")
    return event


def _listed(event: dict[str, object]) -> object:
    """The one pull request a workflow-run or check event lists, ``None`` when it lists none.

    Such an event lists every pull request its commit belongs to. When it lists several, the CLI cannot say which
    one the change is for.
    """
    for part in _LISTING_PARTS:
        listing = event.get(part)
        pulls = listing.get("pull_requests") if isinstance(listing, dict) else None
        if not pulls:
            continue
        if not isinstance(pulls, list) or len(pulls) != 1:
            raise SourceNotIdentifiedError(
                f"The GitHub {part} event lists several pull requests, so the CLI cannot say which one applies."
            )
        return pulls[0]
    return None
