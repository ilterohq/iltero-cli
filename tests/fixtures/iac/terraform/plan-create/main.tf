terraform {
  required_version = "= 1.14.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 5.100.0" }
  }
}

provider "aws" {
  region                      = "eu-west-1"
  access_key                  = "FIXTUREACCESSKEYID"
  secret_key                  = "fixture-secret-key-not-real"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}

variable "db_password" {
  type      = string
  sensitive = true
  default   = "fixture-db-password-not-real"
}

resource "aws_kms_key" "payments" {
  description         = "payments database key"
  enable_key_rotation = true
}

resource "aws_db_instance" "payments" {
  identifier              = "payments"
  engine                  = "postgres"
  engine_version          = "16"
  instance_class          = "db.t3.micro"
  allocated_storage       = 20
  username                = "payments"
  password                = var.db_password
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.payments.arn
  publicly_accessible     = false
  backup_retention_period = 3
  skip_final_snapshot     = true
  tags = {
    environment = "production"
    owner       = "platform"
  }
}

resource "aws_s3_bucket" "logs" {
  bucket = "fixture-payments-logs"
  tags   = { owner = "platform" }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = false
}

resource "aws_security_group" "db" {
  name        = "payments-db"
  description = "database access"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

resource "aws_instance" "bastion" {
  ami           = "ami-0fixture000000000"
  instance_type = "t3.micro"
  user_data     = <<-EOT
    #!/bin/sh
    export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
    export AWS_SECRET_ACCESS_KEY=fixture/secret/not/real
    echo "bootstrap"
  EOT
  tags          = { role = "bastion" }
}

variable "smtp_login" {
  type      = string
  sensitive = true
  default   = "fixture-smtp-login-not-real"
}

module "notify" {
  source     = "./modules/notify"
  for_each   = { primary = "eu-west-1", secondary = "eu-central-1" }
  bucket_id  = aws_s3_bucket.logs.id
  smtp_login = var.smtp_login
  region     = each.value
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "private" {
  count      = 2
  vpc_id     = aws_vpc.main.id
  cidr_block = cidrsubnet(aws_vpc.main.cidr_block, 8, count.index)
}

resource "aws_iam_user" "ci" {
  for_each = toset(["deploy", "audit"])
  name     = "ci-${each.key}"
}

resource "aws_iam_access_key" "ci" {
  for_each = aws_iam_user.ci
  user     = each.value.name
}

resource "aws_ssm_parameter" "connection" {
  name  = "/payments/connection"
  type  = "String"
  value = "postgres://payments:fixture-conn-password-not-real@payments.internal/payments"
}

output "connection" {
  value     = aws_ssm_parameter.connection.value
  sensitive = true
}

output "bucket_name" {
  value = aws_s3_bucket.logs.bucket
}
