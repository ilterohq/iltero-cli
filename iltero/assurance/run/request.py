"""The options every kind of change is checked with, before a stage reads them.

The command only collects the options here. Each stage then takes the
options it needs. If an option has no meaning at that stage, the stage
refuses it. So an option is never ignored without the user knowing. The
options only one kind of change takes, such as an IaC change's plan file,
are kept by that kind of change.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.explain import stage_word
from iltero.assurance.run.origin import RuleOptions, RunOrigin, passed
from iltero.config.load import LoadedConfig
from iltero.core.exceptions import UsageError


@dataclass(frozen=True)
class AssureRequest:
    """Every option shared by all kinds of change, as given. An option that was not given is ``None`` or empty."""

    out_dir: Path
    unit: str
    environment: str | None
    config: LoadedConfig | None
    assertions: list[Path]
    custom_policies: list[Path]
    # One ``--scanner NAME --scanner-report PATH`` pair per report, in the order given.
    scans: tuple[tuple[str, Path], ...]
    advisory: bool
    scratch: Path
    scratch_dir: Path
    opa_path: Path | None
    sandbox: Sandbox
    # Who opened the run: this CLI on its own, or a server.
    origin: RunOrigin
    # Gives the keys that a record an earlier stage wrote is checked with.
    signing_keys_source: SigningKeysSource

    @property
    def rule_options(self) -> RuleOptions:
        """The rule options as given, with the project's configuration."""
        return RuleOptions(self.assertions, self.custom_policies, self.config)

    @property
    def repo(self) -> Path:
        """The project folder: where the configuration is, or else the current directory."""
        return self.config.root if self.config is not None else Path.cwd()

    @property
    def policy(self) -> RedactionPolicy:
        """The project's redaction policy, or the default one when there is no configuration.

        A run the server opened takes no ``redaction.exempt_paths``, in any stage. The CLI refuses a project's policy
        that has some (exit 2).
        """
        return project_policy(self.config) if self.origin.terms.served is None else served_policy(self.config)


def project_policy(config: LoadedConfig | None) -> RedactionPolicy:
    """The redaction policy of the project ``config`` describes, or the default one when there is no configuration."""
    return policy_from_config(config.config.redaction if config is not None else None)


def served_policy(config: LoadedConfig | None) -> RedactionPolicy:
    """The project's redaction policy in a run the server opened, which takes no ``redaction.exempt_paths``."""
    policy = project_policy(config)
    if policy.exempt_paths:
        raise UsageError(
            "A run the server opened takes no redaction.exempt_paths. Remove redaction.exempt_paths from the "
            "project's configuration."
        )
    return policy


def refuse_unused(stage: Stage, given: Mapping[str, object]) -> None:
    """Refuse the options in ``given`` that were passed. None of them has a meaning at ``stage``."""
    given_here = passed(given)
    if given_here:
        raise UsageError(f"The {stage_word(stage.value)} stage does not accept {', '.join(given_here)}.")
