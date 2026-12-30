terraform {
  required_version = "= 1.14.0"
}

variable "api_token" {
  type      = string
  sensitive = true
  default   = "fixture-api-token-not-real"
}

resource "terraform_data" "app" {
  input = "app"
}

resource "terraform_data" "worker" {
  count = 2
  input = "worker-${count.index}"
}

resource "terraform_data" "kept_outside" {
  input = "managed elsewhere from now on"
}

resource "terraform_data" "retired" {
  input = "no longer needed"
}

resource "terraform_data" "settings" {
  input = { tier = "standard", token = var.api_token }
}

resource "terraform_data" "rebuilt" {
  triggers_replace = ["generation-1"]
  input            = "rebuilt"
}
