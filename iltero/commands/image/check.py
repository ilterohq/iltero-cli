"""The ``iltero image`` commands: ``image check`` checks a container image a build pushed, or its deployment, and
``image scan`` scans an image another party built (``scan.py``). Each writes its record under ``--out``.

A build is checked at its plan stage, after the image is pushed. In a project
linked to a server, the check runs in CI, in the build run the server opens for
the application. ``--store`` keeps the record and the files it cites in the run's
storage, and ``--upload`` sends its results and record to the server.
Otherwise, or with ``--local``, it runs a local check.

A deployment of the image to one environment is checked at three stages: its
approval before the deployment, the deployment the pipeline reports, and a
reading of the workload after it. In a project linked to a server, each stage
runs in CI, in the image deploy run the server opens for the application and the
environment. ``--store`` and ``--upload`` work as they do for a build. Otherwise
each is a local check.

The exit code is the stage's verdict, or the store's or the upload's failure
when that ranks higher.
"""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final

import typer
from iltero_schemas.models.common.assertion import Stage

from iltero.commands._params import CONFIG, FORMAT, Format
from iltero.commands.image import admission, options
from iltero.commands.image.build import check_build
from iltero.commands.image.deploy import check_deployment
from iltero.commands.image.options import ImageCheckGiven
from iltero.commands.image.prepared import Prepared, prepare
from iltero.commands.image.scan import scan
from iltero.commands.image.statement import statement
from iltero.core.exit_codes import ExitCode
from iltero.core.validation import DEFAULT_UNIT


class StageChoice(StrEnum):
    PLAN = "plan"
    PRE_DEPLOY = "pre_deploy"
    POST_DEPLOY = "post_deploy"
    POST_VERIFY = "post_verify"


# The contract's name for each stage the command offers.
_STAGES = {choice: Stage(choice.value) for choice in StageChoice}
# What checks each stage: the build at its plan stage, the deployment at the other three.
_CHECKS: Final[dict[StageChoice, Callable[[Prepared, ImageCheckGiven, Stage], ExitCode]]] = {
    StageChoice.PLAN: check_build,
    StageChoice.PRE_DEPLOY: check_deployment,
    StageChoice.POST_DEPLOY: check_deployment,
    StageChoice.POST_VERIFY: check_deployment,
}

app = typer.Typer(
    no_args_is_help=True,
    help="Check container images you build and deploy, and record scan results for images others built.",
)


app.command("scan")(scan)
app.command("statement")(statement)
app.add_typer(admission.app, name="admission")


@app.command("check")
def check(
    ctx: typer.Context,
    stage: Annotated[StageChoice, options.STAGE],
    out: Annotated[Path, options.OUT],
    image: Annotated[str | None, options.IMAGE] = None,
    unit: Annotated[str, options.UNIT] = DEFAULT_UNIT,
    environment: Annotated[str | None, options.ENVIRONMENT] = None,
    build_metadata: Annotated[Path | None, options.BUILD_METADATA] = None,
    image_index: Annotated[Path | None, options.IMAGE_INDEX] = None,
    attestation: Annotated[Path | None, options.ATTESTATION] = None,
    test_report: Annotated[list[Path] | None, options.TEST_REPORT] = None,
    image_layout: Annotated[Path | None, options.IMAGE_LAYOUT] = None,
    scanner: Annotated[list[str] | None, options.SCANNER] = None,
    scanner_report: Annotated[list[Path] | None, options.SCANNER_REPORT] = None,
    scanner_package_list: Annotated[list[Path] | None, options.SCANNER_PACKAGE_LIST] = None,
    vulnerability_database_metadata: Annotated[Path | None, options.VULNERABILITY_DATABASE_METADATA] = None,
    java_database_metadata: Annotated[Path | None, options.JAVA_DATABASE_METADATA] = None,
    vulnerability_database_age_limit_days: Annotated[int | None, options.VULNERABILITY_DATABASE_AGE_LIMIT_DAYS] = None,
    cluster_id: Annotated[str | None, options.CLUSTER_ID] = None,
    workload_before_pods_listing: Annotated[Path | None, options.WORKLOAD_BEFORE_PODS_LISTING] = None,
    workload_after_pods_listing: Annotated[Path | None, options.WORKLOAD_AFTER_PODS_LISTING] = None,
    pods: Annotated[Path | None, options.PODS] = None,
    pod_owners: Annotated[Path | None, options.POD_OWNERS] = None,
    config: Annotated[Path | None, CONFIG] = None,
    assertions: Annotated[list[Path] | None, options.ASSERTIONS] = None,
    custom_policies: Annotated[list[Path] | None, options.CUSTOM_POLICY] = None,
    advisory: Annotated[bool, options.ADVISORY] = False,
    local: Annotated[bool, options.LOCAL] = False,
    application: Annotated[str | None, options.APPLICATION] = None,
    keep_scratch: Annotated[bool, options.KEEP_SCRATCH] = False,
    upload: Annotated[bool, options.UPLOAD] = False,
    store: Annotated[bool, options.STORE] = False,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Check the image a build pushed, or its deployment, against the assertions and write the record under --out.

    Run the plan stage after the build pushes the image. Run the other stages for each deployment of the image.

    The exit code gives the stage's verdict, or a failure that ranks higher, such as a failed upload. With --advisory
    at the plan or pre_deploy stage, a failed or undecided check exits 0.
    """
    given = ImageCheckGiven(
        out=out,
        unit=unit,
        image=image,
        environment=environment,
        build_metadata=build_metadata,
        image_index=image_index,
        attestation=attestation,
        test_report=test_report or [],
        image_layout=image_layout,
        scanner=scanner or [],
        scanner_report=scanner_report or [],
        scanner_package_list=scanner_package_list or [],
        vulnerability_database_metadata=vulnerability_database_metadata,
        java_database_metadata=java_database_metadata,
        vulnerability_database_age_limit_days=vulnerability_database_age_limit_days,
        cluster_id=cluster_id,
        workload_before_pods_listing=workload_before_pods_listing,
        workload_after_pods_listing=workload_after_pods_listing,
        pods=pods,
        pod_owners=pod_owners,
        config=config,
        assertions=assertions or [],
        custom_policies=custom_policies or [],
        advisory=advisory,
        local=local,
        application=application,
        keep_scratch=keep_scratch,
        upload=upload,
        store=store,
        output_format=output_format,
    )
    code = _CHECKS[stage](
        prepare(ctx, out=out, unit=unit, config=config, output_format=output_format), given, _STAGES[stage]
    )
    raise typer.Exit(int(code))
