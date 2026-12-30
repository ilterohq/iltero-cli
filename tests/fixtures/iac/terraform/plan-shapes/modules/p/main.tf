terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

provider "aws" {
  region                      = "eu-central-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  access_key                  = "FIXTUREACCESSKEYID"
  secret_key                  = "fixture-secret-key-not-real"
}

resource "aws_kms_key" "k" {}

output "key_id" {
  value = aws_kms_key.k.key_id
}
