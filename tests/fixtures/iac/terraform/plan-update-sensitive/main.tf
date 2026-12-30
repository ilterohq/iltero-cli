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
  default   = "fixture-new-token-not-real"
}

# Updated in place: one sensitive value is rotated, the other is kept.
resource "terraform_data" "credentials" {
  input = { kept = var.kept_token, rotated = var.rotated_token, tier = "standard" }
}
