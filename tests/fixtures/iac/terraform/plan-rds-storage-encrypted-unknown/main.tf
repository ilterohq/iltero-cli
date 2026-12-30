resource "aws_kms_key" "payments" {
  description = "payments database storage"
}

resource "aws_db_instance" "payments" {
  identifier                  = "payments"
  engine                      = "postgres"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "u"
  manage_master_user_password = true
  backup_retention_period     = 3
  # Whether the storage is encrypted is known only once the key exists.
  storage_encrypted = aws_kms_key.payments.key_id != ""
  kms_key_id        = aws_kms_key.payments.arn
}
