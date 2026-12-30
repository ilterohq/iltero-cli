variable "bucket_id" {
  type = string
}

variable "smtp_login" {
  type      = string
  sensitive = true
}

variable "region" {
  type = string
}

resource "aws_sns_topic" "alerts" {
  name         = "payments-alerts-${var.region}"
  display_name = var.bucket_id
  tags         = { login = var.smtp_login, region = var.region }
}

module "dlq" {
  source = "./dlq"
  name   = "payments-alerts-${var.region}-dlq"
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = jsonencode({ Version = "2012-10-17", Statement = [] })
}

output "topic_arn" {
  value = aws_sns_topic.alerts.arn
}
