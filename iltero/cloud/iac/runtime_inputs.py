"""What the runtime check is given, put together from the run the server opened and the project.

The check itself opens no connection, so everything the server serves it is handed over here.
"""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.iac.runtime.check.project import RuntimeProject
from iltero.assurance.iac.runtime.check.run_words import LeftOut
from iltero.assurance.iac.runtime.check.tracked_inputs import TrackedCheckInputs
from iltero.assurance.run.origin import ServedRules
from iltero.cloud.iac.runtime_session import RuntimeRun
from iltero.cloud.iac.runtime_time_and_tokens import run_terms_of
from iltero.config.load import CONFIG_DIR
from iltero.config.units import UNITS_FILE
from iltero.core.exceptions import IntegrityError, InvalidInputError


def tracked_inputs(
    run: RuntimeRun,
    project: RuntimeProject,
    *,
    scanner: str,
    report: Path | None,
    environment: str,
    out_dir: Path,
    scratch: Path,
    signing_keys_source: SigningKeysSource,
) -> TrackedCheckInputs:
    """The inputs of the check of ``run``.

    The check covers every unit the run owes a record of. A project with a units file is refused when the file leaves
    one of them out.
    """
    answer = run.first_unit_token.answer
    settings = answer.run_settings
    known_from = answer.current_units_known_from
    if known_from is None:
        raise IntegrityError("The server did not say how it knows the current units. The CLI stops.")
    documented = tuple(settings.applied_identities)
    units = run.units_due
    unlisted = sorted(units - set(project.units))
    if project.units_file is not None and unlisted:
        # A unit's record names the units file, and the record format takes none that leaves its own unit out.
        refusal = InvalidInputError(
            f"No record was written. The server's run {answer.run_id} covers units that {CONFIG_DIR}/{UNITS_FILE} at "
            "this commit does not list."
        )
        refusal.next_steps = (
            f"Those units are: {', '.join(unlisted)}.",
            "Run the check at a commit whose units file lists them.",
            "Or deploy the stack with the current units file, then check again.",
        )
        raise refusal
    deployed = {entry.unit for entry in documented} | set(answer.units_without_applied_identities)
    bundle = run.bundle
    return TrackedCheckInputs(
        scanner=scanner,
        report=report,
        rules=ServedRules(Stage.RUNTIME, bundle.identity, bundle.tarball, bundle.owed, bundle.bundled),
        scanner_check_mapping=run.scanner_check_mapping,
        terms=run_terms_of(run, run.first_unit_token),
        units=tuple(sorted(units)),
        applied_identities=documented,
        documents=run.applied_identities,
        expected_cloud_accounts=tuple(settings.expected_cloud_accounts),
        units_without_applied_identities=tuple(answer.units_without_applied_identities),
        current_units_known_from=known_from,
        policy=project.policy,
        source=project.source,
        project_directory=project.project_directory,
        project_tree=project.project_tree,
        environment=environment,
        executor=project.executor,
        out_dir=out_dir,
        scratch=scratch,
        units_file=project.units_file,
        signing_keys_source=signing_keys_source,
        unknown_opening_unit=None if run.first_unit_token.unit in deployed else run.first_unit_token.unit,
    )


def units_left_out(run: RuntimeRun, project: RuntimeProject) -> LeftOut:
    """The units the check of ``run`` does not cover although the project or the server knows them."""
    declared = () if project.units_file is None else project.units
    return LeftOut(
        tuple(unit for unit in declared if unit not in run.units_due),
        tuple(run.first_unit_token.answer.run_settings.units_no_longer_current),
    )
