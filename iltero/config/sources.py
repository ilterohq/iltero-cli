"""Where a run's inputs come from: what was passed, or what the project says.

Every one of these answers the same question in the same order — the flag
wins, then the project's configuration, then nothing. Keeping them together
means a command never has to know that order, and a reader can see at a
glance that all four follow it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

from iltero_schemas.assertions import SHIPPED_DOCUMENTS
from iltero_schemas.models.common.scanners import ScannerRequirement, ScannerRequirements

from iltero.config.load import CONFIG_DIR, CONFIG_FILE, LoadedConfig, load, load_found, parse_yaml, project_root_of
from iltero.config.schema import POSTPONE, ValuesKnownAfterDeployment
from iltero.core.exceptions import EvaluatorError, UsageError

# The file names an assertion file may have.
ASSERTION_SUFFIXES = (".yaml", ".yml")


def starter_assertions() -> list[Path]:
    """The assertion files the installed iltero-schemas ships, in file name order.

    A project adds them with ``include_starter_assertions: true``.
    """
    paths = [document for document in SHIPPED_DOCUMENTS.values() if isinstance(document, Path)]
    if len(paths) != len(SHIPPED_DOCUMENTS):
        raise EvaluatorError(
            "The installed iltero-schemas is not unpacked on disk, so the CLI cannot read its starter assertions."
        )
    return paths


def _stages_of(path: Path) -> list[str]:
    """The stages a shipped starter file names.

    An assertion with a condition names one stage. An assertion that only scanners decide names, under
    ``spec.evidence.stages``, the stages whose scanner results may decide it. A file that names no stage is a broken
    install, not a project error.
    """
    document = parse_yaml(path.read_bytes(), source=str(path))
    spec = document.get("spec") if isinstance(document, dict) else None
    stage = spec.get("stage") if isinstance(spec, dict) else None
    if isinstance(stage, str):
        return [stage]
    evidence = spec.get("evidence") if isinstance(spec, dict) else None
    stages = evidence.get("stages") if isinstance(evidence, dict) else None
    if isinstance(stages, list) and stages and all(isinstance(each, str) for each in stages):
        return stages
    raise EvaluatorError(f"{path}: This starter assertion of the installed iltero-schemas names no stage.")


def starter_files(left_out: list[str]) -> list[Path]:
    """The starter assertion files, less those of a stage the project leaves out of scope.

    The project chose the starter set as a whole, not each file in it. So a
    check for a stage the project leaves out is dropped, rather than refused
    as the project's own would be. A check that names several stages is
    dropped only when the project leaves out every one of them.
    """
    return [path for path in starter_assertions() if not set(_stages_of(path)) <= set(left_out)]


def loaded_config(config: Path | None) -> LoadedConfig | None:
    """The project's configuration: the one named, or the one found from the current directory."""
    return load(project_root_of(config)) if config is not None else load_found(Path.cwd())


def assertion_paths(given: list[Path], config: LoadedConfig | None, *, required: bool) -> list[Path]:
    """Return where the assertions are.

    If there are none, this is a usage error when ``required``. A stage with a
    built-in check (post-deploy) does not require any, and gets an empty list.
    """
    if given:
        return given
    if config is None:
        if not required:
            return []
        raise UsageError(
            "The command has no assertions to check. Pass --assertions, or run it in a project with .iltero/config.yml."
        )
    assertions = config.config.assertions
    if (
        required
        and not assertions.paths
        and not assertions.include_starter_assertions
        and not assertions.custom_policies
    ):
        # A project linked to a server may keep no rules of its own. A run without the server
        # then has nothing to check, and a run that checks nothing must never pass.
        raise UsageError(
            f"{config.path} names no assertions, because the server names this project's assertions. "
            "A run the server did not open has nothing to check. "
            "Set assertions.include_starter_assertions to true, or give --assertions."
        )
    starter = starter_files(list(config.config.stages.out_of_scope)) if assertions.include_starter_assertions else []
    return [*(config.root / path for path in assertions.paths), *starter]


def custom_policy_paths(given: list[Path], config: LoadedConfig | None) -> list[Path]:
    """Where the hand-written policy is, if a project uses any."""
    if given:
        return given
    return [] if config is None else [config.root / path for path in config.config.assertions.custom_policies]


def scanner_check_mapping_path(given: Path | None, config: LoadedConfig | None) -> Path | None:
    """Where the project's own scanner check mapping is: the one passed, or the one the project names, or none."""
    if given is not None:
        return given
    if config is None or config.config.assertions.scanner_check_mapping is None:
        return None
    return config.root / config.config.assertions.scanner_check_mapping


def project_file_declared_in(config: LoadedConfig | None) -> dict[str, str] | None:
    """The project file a stage read, by its path in the project and the digest of its bytes. ``None`` when the stage
    read no project file. The loader reads the file from this one place in the project, whatever path it was given."""
    if config is None:
        return None
    return {"path": f"{CONFIG_DIR}/{CONFIG_FILE}", "digest": config.digest}


def scanner_requirements_declared_in(config: LoadedConfig | None, *, served: bool) -> dict[str, str] | None:
    """The project file a stage names as the source of its required scanner groups. A run the server opened takes its
    groups from the server, so it names no file. Any other run names the project file it read, if any."""
    return None if served else project_file_declared_in(config)


def iac_scanner_requirements_of(given: tuple[str, ...], config: LoadedConfig | None) -> ScannerRequirements:
    """The groups of scanners the run requires: the project's groups, and one group of its own for each scanner passed.

    An option can only add to what the project requires. A scanner passed that the project already requires as a
    group of its own adds nothing, because the project's group is the same group.
    """
    configured: list[frozenset[str]] = (
        [] if config is None else [frozenset(each.any_of) for each in config.config.assertions.iac_scanner_requirements]
    )
    groups = {*configured, *(frozenset({tool}) for tool in given)}
    return tuple(sorted(groups, key=sorted))


def image_scanner_requirements_of(config: LoadedConfig | None) -> tuple[ScannerRequirement, ...]:
    """The groups of image scanners a local image build requires: the project's, or none without a project."""
    if config is None:
        return ()
    return tuple(
        ScannerRequirement(any_of=sorted(group.any_of)) for group in config.config.assertions.image_scanner_requirements
    )


def local_exceptions_path(given: Path | None, config: LoadedConfig | None) -> Path | None:
    """Where the project's own exceptions file is: the one passed, or the one the project names, or none."""
    if given is not None:
        return given
    if config is None or config.config.assertions.local_exceptions is None:
        return None
    return config.root / config.config.assertions.local_exceptions


# What a local run does with a value known only after the deployment when no project says: it postpones
# the check, so a developer's run stays flexible, and post-verify checks it again.
LOCAL_VALUES_KNOWN_AFTER_DEPLOYMENT: Final = POSTPONE


def values_known_after_deployment_of(config: LoadedConfig | None) -> ValuesKnownAfterDeployment:
    """What the project's plan stage gate does with a value known only after the deployment."""
    if config is None:
        return LOCAL_VALUES_KNOWN_AFTER_DEPLOYMENT
    return config.config.assertions.values_known_after_deployment
