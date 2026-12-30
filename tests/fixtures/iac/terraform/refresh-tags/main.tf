terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.69.1"
    }
  }
}
provider "aws" {
  region = "us-east-1"
}
resource "aws_iam_policy" "p" {
  name = "iltero-drift-test"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "s3:GetObject", Resource = "arn:example:s3:::example/*" }]
  })
}
