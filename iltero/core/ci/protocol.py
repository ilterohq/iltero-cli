"""What every CI system tells the CLI, in terms that name no CI system.

A CI system (a hosted service that runs pipeline jobs) is one module that
implements ``CiProvider``. The registry in ``core.ci`` lists them. These
types live apart from the registry so that a provider module can use them
without importing the registry that imports it.

This protocol only reads the job's environment and writes a job output. A CI
system can also issue an identity token for the job. Requesting one is a
network call that handles a credential, so it belongs to ``cloud/``. There
it is a separate protocol, keyed by the same provider ``name``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable

from iltero.core.exceptions import UsageError


@dataclass(frozen=True)
class CiRef:
    """The git ref a CI job runs for, as its CI system reports it.

    ``ref`` is a full ref (``refs/heads/NAME`` or ``refs/tags/NAME``) or a
    bare name. ``source`` says which kind of event gave the ref. A bare name
    has the kind ``bare_type``. When ``bare_type`` is ``None``, a bare name
    does not determine the ref.
    """

    ref: str
    source: str
    bare_type: Literal["branch", "tag"] | None


class CiOutputUnsetError(UsageError):
    """The CI system's output file variable is not set, so ``write_output`` has nowhere to write."""


@runtime_checkable
class CiProvider(Protocol):
    """One CI system. It recognises the system, names its job, reads its ref, hides secrets and writes job outputs.

    ``name`` is the identifier the CLI records for the job's executor.
    ``cli_format`` is the value a user passes to ``--format`` to write a job
    output. The two may differ. A change to the recorded identifier must not
    change the option a pipeline already uses, and the reverse.
    """

    # The identifier the CLI records for the job's executor.
    name: str
    # The ``--format`` value that writes a job output for this CI system.
    cli_format: str
    # The CI system's name as a person writes it, for messages.
    display_name: str
    # Where ``write_output`` puts a value, as the ``--format`` help shows it.
    output_target: str
    # Whether the CI system numbers the attempts of a pipeline run. One that does not gives a re-run a new run.
    counts_attempts: bool

    def detected(self, environ: Mapping[str, str]) -> bool:
        """Whether this CI system runs the current process."""
        ...

    def run_id(self, environ: Mapping[str, str]) -> str | None:
        """The identifier of the current job run, or ``None`` if the CI system gives none."""
        ...

    def attempt(self, environ: Mapping[str, str]) -> int | None:
        """Which attempt of its pipeline run the job is: 1 the first time, higher when re-run; ``None`` if unknown."""
        ...

    def ref(self, environ: Mapping[str, str]) -> CiRef | None:
        """The git ref the job runs for, or ``None`` if the triggering event does not determine one."""
        ...

    def repository(self, environ: Mapping[str, str]) -> str | None:
        """The repository the job runs for, as ``owner/name``, or ``None`` if the CI system does not say."""
        ...

    def pull_request(self, environ: Mapping[str, str]) -> str | None:
        """The pull request the job runs for, or ``None`` when the job runs outside one.

        Raises ``SourceNotIdentifiedError`` when the CI system says the job runs for a pull request but does not
        say which. It names the pull request a record is about; ``started_by_pull_request`` says whether the job
        may preview a plan.
        """
        ...

    def started_by_pull_request(self, environ: Mapping[str, str]) -> bool:
        """Whether a pull request event started the job: the job checks a proposed change before it is merged.

        Only the event that started the job counts. A job started another way that names a pull request, such as
        a deployment after a merge, was not started by one, though ``pull_request`` may name it.
        """
        ...

    def mask(self, value: str) -> None:
        """Tell the CI system to hide ``value`` wherever the job's log would show it.

        Call it before the value can reach the log, for example before it is
        handed to a later step. A CI system that cannot hide a value raises
        ``UsageError``, so the caller never hands the value on in clear.
        """
        ...

    def check_output(self, environ: Mapping[str, str]) -> None:
        """Raise ``CiOutputUnsetError`` unless ``write_output`` has somewhere to write.

        Call it before an action that cannot be undone and whose result must
        then be handed on.
        """
        ...

    def write_output(self, environ: Mapping[str, str], name: str, value: str) -> None:
        """Hand ``name=value`` to later steps of the job.

        Raises ``CiOutputUnsetError`` when the output file variable is not set.
        Raises ``InvalidInputError`` when ``name`` or ``value`` holds a line break.
        """
        ...
