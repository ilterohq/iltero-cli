"""Who opened the run a stage belongs to: this CLI on its own, or a server. Every difference between the two is here.

A local run's record is self-attested. Its id is derived from the
plan, its rules are the project's own, and nothing in its record is fixed by
anyone else.

A run a server opened is held to what the server fixed: the environment,
the assertions it owes, and the enforcement mode. Its id is the one the server
issued. Its rules are the ones the server signed into the bundle, compiled
here from the bundle's sources and compared with the bundle's digests. The
evaluator takes each module from the served bundle. The record says the server opened the
run, and carries none of the server's messages: only the server can confirm
a run it opened.

Two parts describe a run. ``RunTerms`` is plain data: the run's id,
environment, enforcement mode and the commit of the CI job the server verified,
with the checks they imply. A ``RuleSource`` says where
the stage's rules and its bundle come from. A stage asks these two and never
asks which kind of run it is in.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol, TypeAlias

from iltero_schemas.change_types import evaluates_assertion, evaluates_assertion_at
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.bundle import BundleAssertion
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.models.common.fields import EnforcementMode
from iltero_schemas.models.common.scanners import ScannerRequirements
from iltero_schemas.models.common.served_exceptions import ServedExceptions
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping

from iltero.assurance.assertions.built_in import STAGE_OF, shipped_check_digest
from iltero.assurance.assertions.loader import LoadedAssertion, load_bytes
from iltero.assurance.assertions.outside_the_activity import excluded_assertions
from iltero.assurance.bundle.build import EvaluatorBundle, ServedBundleIdentity, build_local_bundle, served_bundle
from iltero.assurance.evaluation.compile import CompiledSet, compile_served
from iltero.assurance.evaluation.custom_policy import package_reader
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.assurance.run.attribution import environment_of
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS, DigestRule
from iltero.assurance.run.enforcement import ADVISORY, ENFORCING, checks_enforced_in_advisory_mode, waivable
from iltero.assurance.run.explain import change_words, stage_word
from iltero.assurance.run.record import RunOpenedBy
from iltero.assurance.run.rules import RuleSet, load_rules
from iltero.assurance.run.served_environment import ServedEnvironment
from iltero.assurance.run.served_scans import ServedImageScans
from iltero.assurance.run.stage_scope import StageScope, served_scope, tool_opened_scope
from iltero.assurance.server_reply import NO_REPLY, StageReply
from iltero.config.load import LoadedConfig
from iltero.config.sources import assertion_paths, custom_policy_paths
from iltero.core.console import print_note
from iltero.core.exceptions import IntegrityError, SourceNotIdentifiedError, UsageError

# How a record counts the assertions a stage expects: fixed by the server, or derived from the project's files.
AssertionsOrigin = Literal["server_pinned", "project_files"]
# How the server knows which units of a stack are current: from the applied identities documents it holds and nothing
# else, or from the project's units file.
CurrentUnitsKnownFrom: TypeAlias = Literal["applied_documents_only", "units_file"]
# The name a bundle's assertion is read under: what the record names it by.
_SERVED_NAME = "{id}@{version}.yaml"
# How many assertions of another change type an error names before it counts the rest, so the message stays short.
_FOREIGN_NAMED = 3


def passed(given: Mapping[str, object]) -> list[str]:
    """The options in ``given`` that were passed: neither absent, off nor empty."""
    return [name for name, value in given.items() if value not in (None, False, (), [])]


@dataclass(frozen=True)
class ServedScannerCheckMapping:
    """The scanner check mapping a run of a stack pinned, as the server served it, once its signature verified and it
    matched the run settings. A stage of the run reads scanner reports with this mapping only."""

    mapping: ScannerCheckMapping
    # The digest of the mapping's canonical JSON, which the signature covers.
    digest: str
    # The digest of the signed descriptor the server served, the key that signed it, and the signature as served.
    descriptor_digest: str
    key_id: str
    signature: str


@dataclass(frozen=True)
class ServedRun:
    """What the server fixed for a run it opened, as a stage needs it.

    ``issued_id`` is the run's id. ``environment`` is the environment a change run deploys to, and ``None`` for a
    build run, which has none. ``advisory`` is the enforcement mode the server set. ``commit`` is the commit of the CI
    job the server verified for this stage. ``expected_stages`` are the stages the run's records must expect, in the
    order they run. ``server_time`` is when the server issued this stage's run token. ``served_exceptions`` are the
    exceptions the server fixed for the run when it opened, served only to the stage the run's activity applies them at,
    and ``None`` everywhere else. ``checks_enforced_in_advisory_mode`` are the checks the server holds the stages before
    the deployment to even in advisory mode, sorted by id.
    """

    issued_id: str
    environment: ServedEnvironment | None
    advisory: bool
    commit: str
    expected_stages: tuple[Stage, ...]
    server_time: str
    served_exceptions: ServedExceptions | None
    checks_enforced_in_advisory_mode: tuple[str, ...]
    # The groups of scanners the run requires, from the environment's policy. The project's settings are not read.
    scanner_requirements: ScannerRequirements
    # How many days old a vulnerability database may be, in an image deploy run. ``None`` in every other run.
    vulnerability_database_age_limit_days: int | None
    # The scanner check mapping the server served, at a plan stage that runs scanners. ``None`` at every other stage.
    scanner_check_mapping: ServedScannerCheckMapping | None
    # The rule the run names its plans by, keyed with the key the server gave the run. Comparing or printing a served
    # run leaves it out, so neither ever reaches the key.
    digests: DigestRule = field(compare=False, repr=False)
    # What the server fixed for the vulnerability scans of a build run that requires scanners. ``None`` in every other
    # run.
    image_scans: ServedImageScans | None = None


@dataclass(frozen=True)
class RunTerms:
    """What a run holds its stages to: who opened it, for which environment and commit, with which enforcement mode.

    ``served`` holds what the server fixed for a run it opened, and is ``None`` for a local run.
    ``advisory`` is the ``--advisory`` option of a local run.
    """

    served: ServedRun | None
    advisory: bool

    def __post_init__(self) -> None:
        if self.served is not None and self.advisory:
            raise ValueError(
                "a run the server opened takes its enforcement mode from the server, never from --advisory"
            )

    @property
    def opened_by(self) -> RunOpenedBy:
        return "local" if self.served is None else "server"

    @property
    def digests(self) -> DigestRule:
        """The rule the run names its plans by: keyed in a run the server opened, of the redacted plan otherwise."""
        return TOOL_RUN_DIGESTS if self.served is None else self.served.digests

    @property
    def assertions_origin(self) -> AssertionsOrigin:
        return "project_files" if self.served is None else "server_pinned"

    @property
    def production(self) -> bool | None:
        """Whether the server classified the run's environment as production. ``None`` for a local run,
        and for a build run, which has no environment."""
        if self.served is None or self.served.environment is None:
            return None
        return self.served.environment.production

    @property
    def served_environment(self) -> ServedEnvironment | None:
        """The environment the server fixed for the run. ``None`` for a local run, and for a build run, which has
        no environment."""
        return None if self.served is None else self.served.environment

    def run_identity(self, local_run_id: str) -> dict[str, str]:
        """The run's id and who opened it. A run the server opened has the id the server issued. Any other run has
        ``local_run_id``, which the caller derives from what the run's first unit checked."""
        value = local_run_id if self.served is None else self.served.issued_id
        return {"id": value, "opened_by": self.opened_by}

    def stage_scope(self, project: StageScope) -> StageScope:
        """The stages the record expects. In a run the server opened, the server decides them. In a local run,
        the project decides them, except that a stage that needs the server is always left out."""
        if self.served is None:
            return tool_opened_scope(project)
        return served_scope(project, self.served.expected_stages)

    def environment(self, given: str | None, source: Source, config: LoadedConfig | None) -> str:
        """The environment the stage is evaluated for: the one the server fixed, or the one the project's rules give."""
        if self.served is None:
            return environment_of(given, source, config)
        opened_for = self._served_environment().name
        if given is not None and given != opened_for:
            raise UsageError(
                f"--environment {given}: The server opened this run for environment {opened_for}. "
                "Check which environment this job deploys to."
            )
        return opened_for

    def _served_environment(self) -> ServedEnvironment:
        """The environment of the change run the server opened. Raise for a build run, which has none."""
        environment = None if self.served is None else self.served.environment
        if environment is None:
            raise IntegrityError(
                "The server opened a build run, which has no environment, but this stage records a change."
            )
        return environment

    def check_source(self, source: Source) -> None:
        """Raise unless a run the server opened can record ``source``.

        The source must be at the commit of the CI job the server verified, and it must name its repository.
        """
        if self.served is None:
            return
        commit = source.commit.sha
        if commit != self.served.commit:
            raise SourceNotIdentifiedError(
                f"The working tree is at commit {commit}, but the server verified a job on {self.served.commit}. "
                f"Check out commit {self.served.commit}, then check again."
            )
        if source.repository is None:
            raise SourceNotIdentifiedError(
                "The CI system names no repository for this job, and the checkout has no origin remote. A record of a "
                "run the server opened names the repository its code comes from. Add an origin remote that names the "
                "repository, then check again."
            )

    def check_prior(self, car: CAR) -> None:
        """Raise unless the record an earlier stage wrote is of this run, and of the commit the server verified."""
        issued = None if self.served is None else self.served.issued_id
        if car.run.opened_by != self.opened_by or (issued is not None and car.run.id != issued):
            raise IntegrityError("The record belongs to a different run from this one.")
        if self.served is None:
            return
        recorded = car.subject.source.commit.sha
        if recorded != self.served.commit:
            raise IntegrityError(
                f"The record is of commit {recorded}, but the server verified this stage's CI job on another commit, "
                f"{self.served.commit}."
            )

    def checks_enforced_in_advisory_mode(self, activity: Activity, stage: Stage) -> list[str] | None:
        """The checks that stop ``stage`` in advisory mode. A run the server opened uses the list the server served
        joined with the activity's fixed list, and a local run the fixed list alone. ``None`` at a stage after the
        deployment."""
        served = None if self.served is None else self.served.checks_enforced_in_advisory_mode
        return checks_enforced_in_advisory_mode(activity, stage, served)

    def enforcement_mode(self, stage: Stage) -> EnforcementMode:
        """Whether a failed or undecided check is waived at ``stage``: only where the stage allows any waiver."""
        if not waivable(stage):
            return ENFORCING
        wanted = self.advisory if self.served is None else self.served.advisory
        return ADVISORY if wanted else ENFORCING


@dataclass(frozen=True)
class RulePaths:
    """Where a stage's rules come from on disk: assertion files and hand-written policy."""

    assertions: list[Path]
    custom_policies: list[Path]


@dataclass(frozen=True)
class RuleOptions:
    """The rule options as given on the command line, and the project's configuration."""

    assertions: list[Path]
    custom_policies: list[Path]
    config: LoadedConfig | None


class RuleSource(Protocol):
    """Where a stage's rules and the bundle the evaluator takes its modules from come from."""

    # Whether the project's own assertion settings apply. A run the server opened uses the server's rules only.
    @property
    def reads_project_settings(self) -> bool:
        """True when the stage's rules come from the project."""
        ...

    def paths(self, given: RuleOptions, *, required: bool) -> RulePaths:
        """Where the rules are on disk. ``required`` says the stage needs assertion files of its own."""
        ...

    def rules(
        self, activity: Activity, stage: Stage, binary: OpaBinary | None, paths: RulePaths, scratch: Path
    ) -> RuleSet:
        """The rules ``activity`` evaluates at ``stage``, and the stages the scope check is held to."""
        ...

    def bundle(self, compiled: CompiledSet, binary: OpaBinary, *, work_dir: Path, base: Path) -> EvaluatorBundle:
        """The bundle the evaluator takes its modules from for ``compiled``."""
        ...

    def kept_bundle(self) -> bytes | None:
        """The bundle the record keeps because it cannot be built again; ``None`` when this CLI builds its own."""
        ...


@dataclass(frozen=True)
class LocalRules:
    """The project's own rules, compiled here, packed into a bundle built here."""

    @property
    def reads_project_settings(self) -> bool:
        return True

    def paths(self, given: RuleOptions, *, required: bool) -> RulePaths:
        return RulePaths(
            assertion_paths(given.assertions, given.config, required=required),
            custom_policy_paths(given.custom_policies, given.config),
        )

    def rules(
        self, activity: Activity, stage: Stage, binary: OpaBinary | None, paths: RulePaths, scratch: Path
    ) -> RuleSet:
        read = None if binary is None else package_reader(binary, scratch)
        return load_rules(paths.assertions, paths.custom_policies, activity=activity, stage=stage, read=read)

    def bundle(self, compiled: CompiledSet, binary: OpaBinary, *, work_dir: Path, base: Path) -> EvaluatorBundle:
        return build_local_bundle(compiled, binary, work_dir=work_dir, base=base)

    def kept_bundle(self) -> bytes | None:
        return None


@dataclass(frozen=True)
class ServedRules:
    """The rules a server signed into the run's bundle, for the stage its token was issued for.

    ``assertions`` are the bundle's assertions the run owes, with their
    sources. ``bundled`` is every assertion the bundle holds, which the stage record sorts into what its activity
    evaluates and what it does not. ``tarball`` is the served bundle, already checked against the
    run settings and signed by a key the signing keys file lists. ``identity`` holds its two
    digests and the key that signed it. The project's own rules are not used.
    """

    stage: Stage
    identity: ServedBundleIdentity
    tarball: bytes
    assertions: tuple[BundleAssertion, ...]
    bundled: tuple[BundleAssertion, ...]

    @property
    def reads_project_settings(self) -> bool:
        return False

    def paths(self, given: RuleOptions, *, required: bool) -> RulePaths:
        if given.config is not None:
            print_note("The CLI does not use the project's assertion settings in this run.")
        return RulePaths([], [])

    def rules(
        self, activity: Activity, stage: Stage, binary: OpaBinary | None, paths: RulePaths, scratch: Path
    ) -> RuleSet:
        if stage is not self.stage:
            raise IntegrityError(
                f"The server issued the run's token for the {stage_word(self.stage.value)} stage, "
                f"not the {stage_word(stage.value)} stage."
            )
        owed = [_loaded(a) for a in self.assertions]
        foreign = sorted(item.assertion.id for item in owed if not evaluates_assertion(activity.name, item.assertion))
        if foreign:
            more = len(foreign) - _FOREIGN_NAMED
            listed = ", ".join(foreign[:_FOREIGN_NAMED]) + (f" and {more} more" if more > 0 else "")
            raise IntegrityError(
                f"The run settings require {listed}, which a run for {change_words(activity.name)} cannot evaluate."
            )
        mine = [item for item in owed if evaluates_assertion_at(activity.name, item.assertion, stage)]
        missing = sorted(activity.always_evaluated.get(stage, frozenset()) - {item.assertion.id for item in mine})
        if missing:
            raise IntegrityError(
                f"The run settings do not include {', '.join(missing)}, which a run for {change_words(activity.name)} "
                f"evaluates at its {stage_word(stage.value)} stage."
            )
        changed = sorted(
            item.assertion.id
            for item in mine
            if item.assertion.id in STAGE_OF and item.document_digest != shipped_check_digest(item.assertion.id)
        )
        if changed:
            raise IntegrityError(f"The run settings change {', '.join(changed)}, which is built in.")
        compiled = compile_served(mine, excluded_assertions(activity, (_loaded(a) for a in self.bundled)))
        expected = {a.id: a.compiled_digest for a in self.assertions}
        for rule in compiled.assertions:
            if rule.compiled_digest != expected[rule.id]:
                raise IntegrityError(
                    f"{rule.id}: The CLI compiles this to a different module from the one in the bundle."
                )
        # Which stages are in scope is the server's to decide; the project's scope holds only this stage to it.
        return RuleSet(compiled, frozenset({stage}), frozenset())

    def bundle(self, compiled: CompiledSet, binary: OpaBinary, *, work_dir: Path, base: Path) -> EvaluatorBundle:
        return served_bundle(self.tarball, self.identity, work_dir=work_dir, base=base)

    def kept_bundle(self) -> bytes | None:
        return self.tarball


@dataclass(frozen=True)
class RunOrigin:
    """Who opened the run, as a stage needs it: the run's terms, where its rules come from, and the server's reply
    for the stage."""

    terms: RunTerms
    rules: RuleSource
    # What the server holds about the run for this stage. Only the pre-deploy stage of a change and the plan stage of
    # an image build read it. Every other stage, and every local run, holds the reply no server supplied.
    reply: StageReply


def local_origin(*, advisory: bool) -> RunOrigin:
    """A local run. No server supplies a reply."""
    return RunOrigin(RunTerms(None, advisory), LocalRules(), NO_REPLY)


def _loaded(assertion: BundleAssertion) -> LoadedAssertion:
    """One of the bundle's assertions, read from its source. Its digests must be the bundle's."""
    name = Path(_SERVED_NAME.format(id=assertion.id, version=assertion.version))
    loaded = load_bytes(name, assertion.source.encode("utf-8"))
    if isinstance(loaded, list):
        raise IntegrityError(f"{assertion.id}: The CLI cannot read the source in the bundle: {loaded[0]}")
    if (loaded.document_digest, loaded.source_digest) != (assertion.digest, assertion.source_digest):
        raise IntegrityError(f"{assertion.id}: Its source does not have the digests that the bundle gives.")
    return loaded
