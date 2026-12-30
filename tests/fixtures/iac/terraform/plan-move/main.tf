terraform {
  required_version = "= 1.14.0"
}

variable "api_token" {
  type      = string
  sensitive = true
  default   = "fixture-api-token-not-real"
}

# Renamed: the object in state keeps its identity and moves to the new address.
moved {
  from = terraform_data.app
  to   = terraform_data.service
}

resource "terraform_data" "service" {
  input = "app"
}

# count → for_each: each instance moves from an index to a key.
moved {
  from = terraform_data.worker[0]
  to   = terraform_data.worker["primary"]
}

moved {
  from = terraform_data.worker[1]
  to   = terraform_data.worker["secondary"]
}

resource "terraform_data" "worker" {
  for_each = toset(["primary", "secondary"])
  input    = "worker-${each.key}"
}

# Forgotten: dropped from state without being destroyed.
removed {
  from = terraform_data.kept_outside
  lifecycle {
    destroy = false
  }
}

# terraform_data.retired is gone from the configuration: it will be destroyed.

# Updated in place.
resource "terraform_data" "settings" {
  input = { tier = "premium", token = var.api_token }
}

# Replaced: the trigger changed.
resource "terraform_data" "rebuilt" {
  triggers_replace = ["generation-2"]
  input            = "rebuilt"
}
