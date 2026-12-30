# A replacement that creates the new object first, where creating it fails.
# Terraform keeps the old object as a deposed object (set aside, not yet deleted) and
# marks the new one tainted. It uses only Terraform's built-in terraform_data resource.
#
# Captured in three steps (see MANIFEST.json):
#   1. apply with generation = "1": one object, not captured;
#   2. apply with generation = "2" (deposed-left): the new object's create-time step fails,
#      so the state holds a tainted object and the old one, deposed;
#   3. apply with generation = "3" (deposed-cleared): the plan replaces the tainted object
#      and deletes the deposed one, and both succeed.

variable "generation" {
  type = string
}

resource "terraform_data" "server" {
  input            = var.generation
  triggers_replace = var.generation

  lifecycle {
    create_before_destroy = true
  }

  # Fails for generation 2 only, after the object is created.
  provisioner "local-exec" {
    command = self.input == "2" ? "exit 1" : "true"
  }
}
