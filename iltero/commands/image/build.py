"""``image check --stage plan``: check the image a build pushed, in the server's build run or in a local run."""

from __future__ import annotations

import os

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.image.build.change_type import BuildStageOptions, ImageRelease, read_image_files
from iltero.assurance.image.build.options import ImageOptions
from iltero.assurance.image.build.stage import attestation_not_sent_notice
from iltero.assurance.image.build.tracked_scans import ScannerSupply
from iltero.assurance.run.request import project_policy, refuse_unused
from iltero.assurance.scanners.pinned import PINNED_SCANNERS, InstalledScanner, this_host
from iltero.cloud.image.build_session import (
    build_session,
    database_download,
    refuse_scan_options_of_a_served_run,
)
from iltero.commands.image.options import ImageCheckGiven, rule_options_of
from iltero.commands.image.prepared import Prepared, run_stage
from iltero.commands.image.scan_paths import scan_file_paths
from iltero.commands.image.served import announce, keep_and_send
from iltero.config.link import link_of, refuse_server_use, warn_of_a_missing_link
from iltero.config.load import repository_of_current_folder
from iltero.core.cache import chosen_cache_dir
from iltero.core.console import print_note
from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode


def _refuse_deployment_options(given: ImageCheckGiven, stage: Stage) -> None:
    refuse_unused(
        stage,
        {
            "--environment": given.environment,
            "--cluster-id": given.cluster_id,
            "--workload-before-pods-listing": given.workload_before_pods_listing,
            "--workload-after-pods-listing": given.workload_after_pods_listing,
            "--pods": given.pods,
            "--pod-owners": given.pod_owners,
        },
    )


def _scanner_supply(prepared: Prepared) -> ScannerSupply:
    """The pinned scanners in the cache, and the download of their databases. Nothing is read until a stage scans."""

    def installed(tool: str) -> InstalledScanner:
        cache_dir = chosen_cache_dir(prepared.settings.cache_dir, repository=repository_of_current_folder())
        return PINNED_SCANNERS[tool].installed(this_host(), cache_dir)

    return ScannerSupply(installed, database_download(os.environ))


def check_build(prepared: Prepared, given: ImageCheckGiven, stage: Stage) -> ExitCode:
    """Check the build and return the exit code: the stage's verdict, or the store's or upload's when it ranks
    higher."""
    _refuse_deployment_options(given, stage)
    if given.image is None:
        raise UsageError("--image is required. Give the image the build pushed, as repository[:tag]@sha256:<digest>.")
    project, unit = prepared.project, given.unit
    refuse_server_use(project, {"--upload": given.upload, "--store": given.store})
    warn_of_a_missing_link(project, prepared.settings.api_url)
    # In a run the server opens the CLI scans the image itself, so scan files are refused before any file is read.
    refuse_scan_options_of_a_served_run(
        {
            "--scanner/--scanner-report": given.scanner or given.scanner_report,
            "--scanner-package-list": given.scanner_package_list,
            "--vulnerability-database-metadata": given.vulnerability_database_metadata,
            "--java-database-metadata": given.java_database_metadata,
            "--vulnerability-database-age-limit-days": given.vulnerability_database_age_limit_days,
        },
        link=link_of(project),
        local=given.local,
    )
    # The image and its files are read and checked before the server opens a run or fixes an image for the unit.
    scans = scan_file_paths(
        scanner=given.scanner,
        scanner_report=given.scanner_report,
        scanner_package_list=given.scanner_package_list,
        vulnerability_database_metadata=given.vulnerability_database_metadata,
        java_database_metadata=given.java_database_metadata,
        age_limit_days=given.vulnerability_database_age_limit_days,
        image_layout=given.image_layout,
        project=prepared.project,
    )
    files = read_image_files(
        ImageOptions(
            image=given.image,
            build_metadata=given.build_metadata,
            image_index=given.image_index,
            attestation=given.attestation,
            test_reports=tuple(given.test_report),
            image_layout=given.image_layout,
            scans=scans,
            age_limit_days=given.vulnerability_database_age_limit_days,
        ),
        project_policy(project),
    )
    session = build_session(
        os.environ,
        unit=unit,
        image=files.image,
        link=link_of(project),
        application=given.application,
        api_url=prepared.settings.api_url,
        refused={
            "--assertions": given.assertions,
            "--custom-policy": given.custom_policies,
            "--advisory": given.advisory,
        },
        advisory=given.advisory,
        local=given.local,
        upload=given.upload,
        store=given.store,
        signing_keys_source=prepared.signing_keys_source,
    )
    announce(session, prepared.output, store=given.store)
    if session.server is not None:
        notice = attestation_not_sent_notice(files, session.origin.reply)
        if notice is not None:
            print_note(notice)
    outcome = run_stage(
        prepared,
        stage,
        unit=unit,
        rules=rule_options_of(given),
        origin=session.origin,
        adapter=ImageRelease(),
        stage_options=BuildStageOptions(files, _scanner_supply(prepared)),
    )
    return keep_and_send(
        session,
        prepared.output,
        outcome.exit_code,
        out_dir=prepared.out_dir,
        unit=unit,
        stage=stage,
        store=given.store,
        upload=given.upload,
    )
