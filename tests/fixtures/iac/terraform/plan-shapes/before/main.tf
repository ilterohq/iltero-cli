# The state the plan is made against: three plain objects.
terraform {
  required_version = "= 1.14.0"
}

resource "terraform_data" "old" {
  input = "v1"
}

resource "terraform_data" "gone" {
  input = "v1"
}

resource "terraform_data" "cbd" {
  input = "v1"
}
