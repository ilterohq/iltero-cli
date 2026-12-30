resource "aws_db_instance" "noncompliant" {
  #checkov:skip=CKV_AWS_16:accepted for test
  identifier          = "noncompliant"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "u"
  manage_master_user_password = true
  storage_encrypted   = false
  publicly_accessible = true
}
