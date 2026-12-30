terraform {
  required_providers {
    aws    = { source = "hashicorp/aws" }
    awscc  = { source = "hashicorp/awscc" }
    random = { source = "hashicorp/random" }
    null   = { source = "hashicorp/null" }
  }
}

provider "aws" {
  # Fake keys come from the environment of the capture, so the plan holds none.
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

provider "awscc" {
  region     = "us-east-1"
  # A local stub answers the identity check, so no request reaches AWS.
  endpoints = { sts = "http://127.0.0.1:47123" }
}

resource "aws_s3_bucket" "logs" {
  bucket = "plan-capture-logs-bucket"
}

resource "awscc_s3_bucket" "data" {
  bucket_name = "plan-capture-data-bucket"
}

# A project check names this type, so it stays in scope.
resource "random_password" "db" {
  length  = 12
  special = false
}

# No check names this type, so it is left out as creating nothing outside the tool.
resource "random_id" "suffix" {
  byte_length = 4
}

resource "null_resource" "plain" {}

resource "null_resource" "with_provisioner" {
  provisioner "local-exec" {
    command = "echo null-resource-provisioner"
  }
}

removed {
  from = null_resource.retired
  provisioner "local-exec" {
    when    = destroy
    command = "echo removed-with-destroy-provisioner"
  }
}
