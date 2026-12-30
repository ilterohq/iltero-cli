"""``image check --stage pre_deploy | post_deploy | post_verify``: check a deployment of the image, in the server's
image deploy run or in a local run."""

from __future__ import annotations

import os
from dataclasses import replace

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.file_names import check_file_names
from iltero.assurance.image.deploy.change_type import ImageDeploymentChange
from iltero.assurance.image.deploy.options import DeployOptions
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.request import refuse_unused
from iltero.cloud.image.deploy_session import StageOutOfScope, deploy_session
from iltero.commands.image.options import ImageCheckGiven, rule_options_of
from iltero.commands.image.prepared import Prepared, run_stage
from iltero.commands.image.served import announce, keep_and_send
from iltero.config.link import link_of, refuse_server_use, warn_of_a_missing_link
from iltero.core.exit_codes import ExitCode


def _refuse_build_options(given: ImageCheckGiven, stage: Stage) -> None:
    refuse_unused(
        stage,
        {
            "--build-metadata": given.build_metadata,
            "--image-index": given.image_index,
            "--attestation": given.attestation,
            "--test-report": given.test_report,
            "--image-layout": given.image_layout,
            "--scanner/--scanner-report": given.scanner or given.scanner_report,
            "--scanner-package-list": given.scanner_package_list,
            "--vulnerability-database-metadata": given.vulnerability_database_metadata,
            "--java-database-metadata": given.java_database_metadata,
            "--vulnerability-database-age-limit-days": given.vulnerability_database_age_limit_days,
            "--local": given.local,
        },
    )


def check_deployment(prepared: Prepared, given: ImageCheckGiven, stage: Stage) -> ExitCode:
    """Check one stage of the deployment and return the exit code: the stage's verdict, or the store's or upload's
    when it ranks higher."""
    _refuse_build_options(given, stage)
    stage_options = DeployOptions(
        image=given.image,
        cluster_id=given.cluster_id,
        workload_before_pods_listing=given.workload_before_pods_listing,
        workload_after_pods_listing=given.workload_after_pods_listing,
        pods=given.pods,
        pod_owners=given.pod_owners,
    )
    # The CLI refuses these options before it asks the server for anything. The first reply request fixes the unit's
    # image for the run.
    refuse_unused(stage, stage_options.unused_at(stage))
    project = prepared.project
    refuse_server_use(project, {"--upload": given.upload, "--store": given.store})
    warn_of_a_missing_link(project, prepared.settings.api_url)
    check_file_names(
        {
            "--workload-before-pods-listing": given.workload_before_pods_listing,
            "--workload-after-pods-listing": given.workload_after_pods_listing,
            "--pods": given.pods,
            "--pod-owners": given.pod_owners,
        }
    )
    session = deploy_session(
        os.environ,
        stage=stage,
        layout=OutLayout(prepared.out_dir, given.unit),
        options=stage_options,
        link=link_of(project),
        application=given.application,
        environment=given.environment,
        api_url=prepared.settings.api_url,
        refused={
            "--assertions": given.assertions,
            "--custom-policy": given.custom_policies,
            "--advisory": given.advisory,
        },
        advisory=given.advisory,
        signing_keys_source=prepared.signing_keys_source,
    )
    if isinstance(session, StageOutOfScope):
        # The record and the server agree the run leaves this stage out. Nothing is checked, written, stored or
        # uploaded.
        return prepared.output.out_of_scope(session, store=given.store, upload=given.upload)
    announce(session, prepared.output, store=given.store)
    outcome = run_stage(
        prepared,
        stage,
        unit=given.unit,
        rules=rule_options_of(given),
        origin=session.origin,
        adapter=ImageDeploymentChange(),
        stage_options=replace(stage_options, cited_scan_files=session.cited_scan_files),
    )
    return keep_and_send(
        session,
        prepared.output,
        outcome.exit_code,
        out_dir=prepared.out_dir,
        unit=given.unit,
        stage=stage,
        store=given.store,
        upload=given.upload,
    )
