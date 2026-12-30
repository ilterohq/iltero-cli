"""What every stage of ``image check`` sets up before it runs: the settings, the folders and the project."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

import typer
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.opa import EVALUATOR_MEMORY_BYTES, EVALUATOR_TIMEOUT_SECONDS

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.change_types.protocol import ChangeTypeAdapter, OptionsT, check_stage
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.run.origin import RunOrigin
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import AssureOutcome
from iltero.commands._check_output import CheckOutput
from iltero.commands._params import Format, root_options
from iltero.commands.image.options import RuleOptions
from iltero.config.load import LoadedConfig
from iltero.config.sources import loaded_config
from iltero.config.units import check_unit
from iltero.core.fs import resolve_out_dir, resolve_scratch_dir
from iltero.core.scratch import scratch_run
from iltero.core.settings import IlteroSettings


@dataclass(frozen=True)
class Prepared:
    """The settings, the folders and the project a stage of ``image check`` runs with, and how it prints."""

    settings: IlteroSettings
    scratch_dir: Path
    out_dir: Path
    project: LoadedConfig | None
    output: CheckOutput
    # The server's signing keys file. It is read or downloaded only if something a server signed is checked.
    signing_keys_source: SigningKeysSource


def prepare(ctx: typer.Context, *, out: Path, unit: str, config: Path | None, output_format: Format) -> Prepared:
    """Resolve the settings, the scratch and output folders and the project, and check the unit's name."""
    root = root_options(ctx)
    settings = IlteroSettings()
    scratch_dir = resolve_scratch_dir(
        root.scratch_dir,
        settings.scratch_dir,
        workspace=Path.cwd(),
        allow_scratch_in_working_tree=root.allow_scratch_in_working_tree,
    )
    out_dir = resolve_out_dir(out, scratch_dir=scratch_dir)
    project = loaded_config(config)
    check_unit(project, unit)
    signing_keys_source = SigningKeysSource(settings.signing_keys_file, option_offered=False, config_file=config)
    signing_keys_source.keep_apart_from(out_dir)
    return Prepared(
        settings, scratch_dir, out_dir, project, CheckOutput(output_format, signing_keys_source), signing_keys_source
    )


def run_stage(
    prepared: Prepared,
    stage: Stage,
    *,
    unit: str,
    rules: RuleOptions,
    origin: RunOrigin,
    adapter: ChangeTypeAdapter[OptionsT],
    stage_options: OptionsT,
) -> AssureOutcome:
    """Run ``stage`` with ``adapter`` in a scratch folder of its own, then show its result in the format asked for."""
    with scratch_run(prepared.scratch_dir, stage.value, keep=rules.keep_scratch) as scratch:
        request = AssureRequest(
            out_dir=prepared.out_dir,
            unit=unit,
            environment=rules.environment,
            config=prepared.project,
            assertions=rules.assertions,
            custom_policies=rules.custom_policies,
            # An image stage reads no scanner report the pipeline gives to the evaluation input.
            scans=(),
            advisory=rules.advisory,
            scratch=scratch,
            scratch_dir=prepared.scratch_dir,
            opa_path=prepared.settings.opa_path,
            sandbox=Sandbox(timeout_seconds=EVALUATOR_TIMEOUT_SECONDS, memory_bytes=EVALUATOR_MEMORY_BYTES),
            origin=origin,
            signing_keys_source=prepared.signing_keys_source,
        )
        outcome = check_stage(adapter, stage, request, stage_options)

    return replace(outcome, exit_code=prepared.output.stage_result(outcome, prepared.out_dir))
