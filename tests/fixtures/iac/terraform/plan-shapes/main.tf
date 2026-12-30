# Renamed, forgotten, and replaced with create_before_destroy.
resource "terraform_data" "new" {
  input = "v1"
}

moved {
  from = terraform_data.old
  to   = terraform_data.new
}

removed {
  from = terraform_data.gone
  lifecycle {
    destroy = false
  }
}

resource "terraform_data" "cbd" {
  input            = "v2"
  triggers_replace = ["v2"]
  lifecycle {
    create_before_destroy = true
  }
}

# A module repeated with count, holding a nested module repeated with count.
module "m" {
  source = "./modules/m"
  count  = 11
  i      = count.index
}

# A module with its own provider block, and an output the root refers to.
module "p" {
  source = "./modules/p"
}

resource "aws_kms_alias" "al" {
  name          = "alias/fixture"
  target_key_id = module.p.key_id
}

# Write-only attributes: a constant and a sensitive variable.
variable "wo" {
  type      = string
  sensitive = true
  default   = "fixture-wo-variable-not-real"
}

resource "aws_db_instance" "w" {
  provider            = aws.west
  identifier          = "w"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "u"
  password_wo         = "fixture-wo-constant-not-real"
  password_wo_version = 1
  skip_final_snapshot = true
}

resource "aws_db_instance" "w2" {
  identifier          = "w2"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "u"
  password_wo         = var.wo
  password_wo_version = 1
  skip_final_snapshot = true
}

# A resource switched off with count = 0: it is configured but not planned.
resource "aws_ssm_parameter" "off" {
  count = 0
  name  = "/fixture/off"
  type  = "SecureString"
  value = "fixture-unplanned-secret-not-real"
}

# Networking: peers, a child object, both sides of one rule, a local, a data source.
resource "aws_vpc" "v" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_vpc_endpoint" "ep" {
  vpc_id       = aws_vpc.v.id
  service_name = "com.amazonaws.eu-west-1.s3"
}

resource "aws_security_group" "sg" {
  name   = "sg"
  vpc_id = aws_vpc.v.id
}

resource "aws_security_group" "sg2" {
  name   = "sg2"
  vpc_id = aws_vpc.v.id
}

resource "aws_security_group_rule" "r" {
  type                     = "ingress"
  from_port                = 1
  to_port                  = 1
  protocol                 = "tcp"
  security_group_id        = aws_security_group.sg.id
  source_security_group_id = aws_security_group.sg2.id
}

resource "aws_subnet" "s" {
  vpc_id     = aws_vpc.v.id
  cidr_block = "10.0.1.0/24"
}

locals {
  vpc_id = aws_vpc.v.id
}

resource "aws_subnet" "via_local" {
  vpc_id     = local.vpc_id
  cidr_block = "10.0.2.0/24"
}

# A nested block with a reference, a dynamic block, depends_on, and a map key named "references".
resource "aws_lb" "lb" {
  name = "lb"
  subnet_mapping {
    subnet_id = aws_subnet.s.id
  }
  dynamic "access_logs" {
    for_each = [aws_s3_bucket.b.id]
    content {
      bucket  = access_logs.value
      enabled = true
    }
  }
  depends_on = [aws_vpc.v]
  tags       = { references = "not a reference" }
}

resource "aws_s3_bucket" "b" {
  bucket = "fixture-bucket"
  tags   = { references = "AKIAIOSFODNN7EXAMPLE" }
  provisioner "local-exec" {
    command = "echo token=fixture-provisioner-token-not-real ${aws_vpc.v.id}"
  }
  provisioner "remote-exec" {
    inline = ["echo hi"]
    connection {
      type     = "ssh"
      host     = "h"
      password = "fixture-connection-password-not-real"
    }
  }
}

data "aws_iam_policy_document" "d" {
  statement {
    actions   = ["s3:GetObject"]
    resources = [aws_s3_bucket.b.arn]
  }
}

resource "aws_s3_bucket_policy" "bp" {
  bucket = aws_s3_bucket.b.id
  policy = data.aws_iam_policy_document.d.json
}

check "bucket_named" {
  assert {
    condition     = aws_s3_bucket.b.bucket != ""
    error_message = "empty"
  }
}

output "vpc" {
  value = aws_vpc.v.id
}
