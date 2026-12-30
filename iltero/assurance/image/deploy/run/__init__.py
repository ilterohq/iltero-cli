"""The three stages of an image deployment. They are pre-deploy, post-deploy and post-verify."""

from iltero.assurance.image.deploy.run.post_deploy import assure_image_post_deploy
from iltero.assurance.image.deploy.run.post_verify import assure_image_post_verify
from iltero.assurance.image.deploy.run.pre_deploy import assure_image_pre_deploy

__all__ = ["assure_image_post_deploy", "assure_image_post_verify", "assure_image_pre_deploy"]
