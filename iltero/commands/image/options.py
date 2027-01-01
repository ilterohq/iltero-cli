"""The options of ``iltero image check``, kept apart so the command module stays short. ``image scan`` has its own, in
``scan_options``."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import typer
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.models.image.served_databases import SCANNER_WORDS
from iltero_schemas.models.image.vulnerability_scans import MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS

from iltero.assurance.image.build.build_tools import BUILD_TOOLS, DEFAULT_BUILD_TOOL
from iltero.assurance.image.build.reports import DEFAULT_TEST_REPORT_FORMAT, TEST_REPORT_FORMATS
from iltero.assurance.image.vulnerability_scanners.registry import DATABASE_METADATA_TOOL, PACKAGE_LIST_TOOL
from iltero.commands._params import Format, validated
from iltero.config.schema import validate_environment_name
from iltero.core.validation import validate_uid, validate_unit_name

# The build tool whose metadata file the command reads, and the format of a test report. The help names them.
BUILD_TOOL = BUILD_TOOLS[DEFAULT_BUILD_TOOL]
TEST_REPORT_FORMAT = TEST_REPORT_FORMATS[DEFAULT_TEST_REPORT_FORMAT]
# The scanner that writes a package list, and the one whose database metadata is given, as the help names them.
_LISTING_SCANNER = SCANNER_WORDS[PACKAGE_LIST_TOOL]
_METADATA_SCANNER = SCANNER_WORDS[DATABASE_METADATA_TOOL]

STAGE = typer.Option(
    "--stage",
    help="The stage to evaluate. Give plan for a build. Give pre_deploy, post_deploy or post_verify for a deployment.",
    show_default=False,
)
OUT = typer.Option("--out", help="Folder to write the record under.", show_default=False)
IMAGE = typer.Option(
    "--image",
    help="At the plan stage, the image the build pushed: repository[:tag]@sha256:<digest>. At the pre_deploy and "
    "post_deploy stages, the image the deployment deploys: repository@sha256:<digest>.",
    show_default=False,
)
ENVIRONMENT = typer.Option(
    "--environment",
    help="The environment the image is deployed to. Required in a project linked to a server. Otherwise the "
    "default is the one the project's rules give the current branch.",
    callback=validated(validate_environment_name, "--environment"),
)
CLUSTER_ID = typer.Option(
    "--cluster-id",
    help="Post-verify: the uid of the kube-system namespace of the cluster the workload runs on.",
    callback=validated(validate_uid, "--cluster-id"),
)
WORKLOAD_BEFORE_PODS_LISTING = typer.Option(
    "--workload-before-pods-listing",
    help="Post-verify: a file with the workload object, read with kubectl get --raw before you list its pods.",
    readable=False,
)
WORKLOAD_AFTER_PODS_LISTING = typer.Option(
    "--workload-after-pods-listing",
    help="Post-verify: a file with the same workload object, read again after you list its pods.",
    readable=False,
)
PODS = typer.Option(
    "--pods",
    help="Post-verify: a file with the workload's pods, read with kubectl get --raw as one PodList.",
    readable=False,
)
POD_OWNERS = typer.Option(
    "--pod-owners",
    help="Post-verify, for a Deployment: a file with its ReplicaSets, read with kubectl get --raw as one "
    "ReplicaSetList.",
    readable=False,
)
UNIT = typer.Option(
    "--unit",
    help="A name for the part of your project this image is built from. Use it when several images share --out.",
    callback=validated(validate_unit_name, "--unit"),
)
BUILD_METADATA = typer.Option(
    "--build-metadata",
    help=f"The {BUILD_TOOL.display_name} metadata file ({BUILD_TOOL.metadata_command}), which ties the tag in "
    "--image to its digest. Required when --image names a tag.",
    readable=False,
)
IMAGE_INDEX = typer.Option(
    "--image-index",
    help="The image's index as the registry holds it, for an image built for several platforms.",
    readable=False,
)
ATTESTATION = typer.Option(
    "--attestation",
    help="The build's signed SLSA (Supply-chain Levels for Software Artifacts) provenance, a Sigstore bundle. "
    "The CLI does not check its signature.",
    readable=False,
)
TEST_REPORT = typer.Option(
    "--test-report", help=f"A test report in {TEST_REPORT_FORMAT.display_name}. Repeatable.", readable=False
)
IMAGE_LAYOUT = typer.Option(
    "--image-layout",
    help="Plan stage: the image as an OCI image layout folder, which holds the image's index and the manifest of each "
    "platform image. Use it instead of --image-index. Required when the run requires image scanners.",
    readable=False,
)
SCANNER = typer.Option(
    "--scanner",
    help=f"In a local run only, at the plan stage: the scanner that wrote a --scanner-report, "
    f"{' or '.join(IMAGE_SCANNER_TOOLS)}. Give them in the same order as the reports. Repeatable.",
)
SCANNER_REPORT = typer.Option(
    "--scanner-report",
    help="In a local run only, at the plan stage: a vulnerability scan report file, one for each platform image. "
    "Give one "
    "--scanner for each report, in the same order. Repeatable.",
    readable=False,
)
SCANNER_PACKAGE_LIST = typer.Option(
    "--scanner-package-list",
    help=f"In a local run only, at the plan stage: the CycloneDX package list {_LISTING_SCANNER} wrote beside a "
    f"{_LISTING_SCANNER} report. Repeatable.",
    readable=False,
)
VULNERABILITY_DATABASE_METADATA = typer.Option(
    "--vulnerability-database-metadata",
    help=f"In a local run only, at the plan stage: the metadata.json of the {_METADATA_SCANNER} vulnerability database "
    "the scan used.",
    readable=False,
)
JAVA_DATABASE_METADATA = typer.Option(
    "--java-database-metadata",
    help=f"In a local run only, at the plan stage: the metadata.json of the {_METADATA_SCANNER} Java database the scan "
    "used.",
    readable=False,
)
VULNERABILITY_DATABASE_AGE_LIMIT_DAYS = typer.Option(
    "--vulnerability-database-age-limit-days",
    help="In a local run only, at the plan stage: how many days old a scan's vulnerability database may be, from 1 to "
    f"{MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS}. Without it, no scan's age is judged.",
    min=1,
    max=MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS,
    show_default=False,
)
ASSERTIONS = typer.Option(
    "--assertions",
    help="In a local run only: an assertion file or folder. Repeatable. Default: the paths in the configuration.",
)
CUSTOM_POLICY = typer.Option(
    "--custom-policy",
    help="In a local run only: a folder of hand-written Rego policy with its own manifest.yaml. Repeatable.",
    readable=False,
)
ADVISORY = typer.Option(
    "--advisory",
    help="In a local run only, at the plan and pre_deploy stages: do not fail the step on a failed or undecided "
    "check. Configuration cannot set it.",
)
LOCAL = typer.Option(
    "--local",
    help="In a project linked to a server, check the image on this machine, or in a CI job a pull request started. "
    "The record is a local record and cannot be uploaded.",
)
APPLICATION = typer.Option(
    "--application",
    help="The name of the image's application, as the server names it. Required in a project linked to a server.",
)
KEEP_SCRATCH = typer.Option("--keep-scratch", help="Keep this command's scratch files for inspection.")
UPLOAD = typer.Option("--upload", help="After the stage, send its results and the record to the run's server.")
STORE = typer.Option(
    "--store",
    help="After the stage, keep the record and every file it cites in the storage the server names for the run. "
    "The CLI uses the pipeline's own cloud credentials.",
)


@dataclass(frozen=True)
class ImageCheckGiven:
    """Every option of ``image check`` as given. An option that was not given is ``None``, empty or false."""

    out: Path
    unit: str
    image: str | None
    environment: str | None
    build_metadata: Path | None
    image_index: Path | None
    attestation: Path | None
    test_report: list[Path]
    image_layout: Path | None
    scanner: list[str]
    scanner_report: list[Path]
    scanner_package_list: list[Path]
    vulnerability_database_metadata: Path | None
    java_database_metadata: Path | None
    vulnerability_database_age_limit_days: int | None
    cluster_id: str | None
    workload_before_pods_listing: Path | None
    workload_after_pods_listing: Path | None
    pods: Path | None
    pod_owners: Path | None
    config: Path | None
    assertions: list[Path]
    custom_policies: list[Path]
    advisory: bool
    local: bool
    application: str | None
    keep_scratch: bool
    upload: bool
    store: bool
    output_format: Format


@dataclass(frozen=True)
class RuleOptions:
    """The options that choose which rules a stage evaluates, and whether it keeps its scratch files."""

    environment: str | None
    assertions: list[Path]
    custom_policies: list[Path]
    advisory: bool
    keep_scratch: bool


def rule_options_of(given: ImageCheckGiven) -> RuleOptions:
    """The rule options of ``image check`` as given."""
    return RuleOptions(given.environment, given.assertions, given.custom_policies, given.advisory, given.keep_scratch)
