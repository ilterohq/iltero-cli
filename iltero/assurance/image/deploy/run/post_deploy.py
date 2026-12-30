"""The post-deploy stage of an image deployment: the image the pipeline reports it deployed.

The CLI talks to no cluster and no deploy tool. The pipeline says which image
it deployed, by its repository and digest. The report names no time. The
pipeline reported the deployment by the time the stage ran. The built-in
check ``ILT.IMAGE.DEPLOYMENT.CONTENT.DEPLOYED_IMAGE_MATCHES``
compares that image with the one the pre-deploy stage checked.
"""

from __future__ import annotations

from typing import Final

from iltero_schemas.canonical import digest_of, now_rfc3339_milliseconds
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.image.deploy import ImageDeployment

from iltero.assurance.image.deploy.context import DEPLOYMENT_SUBJECT, checked_part
from iltero.assurance.image.deploy.options import DeployOptions
from iltero.assurance.image.deploy.run.common import (
    ACTIVITY,
    DeployInputs,
    Evaluated,
    check_later_stage,
    deploy_inputs,
    deploy_scope,
    deployed_image,
    evaluate_later_stage,
    layout_of,
    recorded_envelope,
    stage_rules,
    write_later_stage,
)
from iltero.assurance.image.reference import ImageReference
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.prior import Prior, read_prior, rejoin_run, require_record
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import AssureOutcome, StageFiles, runner_time
from iltero.core.fs import ensure_output_dir, exclusive

STAGE: Final = Stage.POST_DEPLOY


def _record(inputs: DeployInputs, layout: OutLayout, image: ImageReference, prior: Prior) -> AssureOutcome:
    check_later_stage(inputs, prior)
    rules = stage_rules(inputs, STAGE)
    observed_at = now_rfc3339_milliseconds()
    run_record = rejoin_run(
        layout, prior, started_at=observed_at, stages=deploy_scope(inputs), units_file=inputs.units_file
    )
    reference_time = runner_time(observed_at)
    deployment = ImageDeployment.model_validate(
        {
            "repository": image.repository,
            "digest": image.digest,
            "reported_by": "pipeline",
        }
    )
    reported = deployment.model_dump(mode="json", by_alias=True)
    redaction = checked_part(reported, inputs.policy, subject=DEPLOYMENT_SUBJECT)
    envelope = recorded_envelope(inputs, prior, reference_time, {"deployment": reported})
    run, ran = evaluate_later_stage(inputs, rules, envelope, prior, STAGE)
    stage_files = StageFiles(layout, STAGE, observed_at)
    ensure_output_dir(layout.stage_dir(STAGE))
    evaluated = Evaluated(
        stage_files,
        reference_time,
        rules.compiled,
        run,
        ran,
        redaction,
        digest_of(reported),
        approvals=None,
        commit_review=None,
        # Only the pre-deploy stage applies served exceptions.
        served_exceptions=None,
    )
    return write_later_stage(
        inputs, prior, evaluated, run_record=run_record, change_part={"deployment": reported}, evidence=[]
    )


def assure_image_post_deploy(request: AssureRequest, options: DeployOptions) -> AssureOutcome:
    """Run the post-deploy stage of one image deployment and add it to the unit's record."""
    inputs = deploy_inputs(request, options, STAGE, options.unused_at(STAGE))
    image = deployed_image(options)
    layout = layout_of(inputs)
    # Before the locks below, which need the unit's folder.
    require_record(layout, ACTIVITY)
    with exclusive(layout.run_file), exclusive(layout.car_file):
        return _record(inputs, layout, image, read_prior(layout, STAGE, ACTIVITY, request.signing_keys_source))
