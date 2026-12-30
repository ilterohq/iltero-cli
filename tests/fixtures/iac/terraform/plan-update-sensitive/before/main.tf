terraform {
  required_version = "= 1.14.0"
}

variable "kept_token" {
  type      = string
  sensitive = true
  default   = "fixture-kept-token-not-real"
}

variable "rotated_token" {
  type      = string
  sensitive = true
  default   = "fixture-old-token-not-real"
}

# Two sensitive values, both hidden before and after the change.
resource "terraform_data" "credentials" {
  input = { kept = var.kept_token, rotated = var.rotated_token, tier = "standard" }
}
