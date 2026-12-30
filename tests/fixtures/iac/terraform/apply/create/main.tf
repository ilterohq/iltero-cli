# Every resource uses a local-only provider: nothing here reaches a cloud.

resource "random_id" "suffix" {
  byte_length = 3
}

resource "random_id" "old_name" {
  byte_length = 2
}

resource "random_id" "retired" {
  byte_length = 2
}

resource "random_id" "kept_outside" {
  byte_length = 2
}

resource "random_password" "db" {
  length = 20
}

resource "terraform_data" "config" {
  input = "v1"
}

module "svc" {
  source   = "./modules/svc"
  for_each = toset(["api", "worker"])
  name     = each.key
  suffix   = random_id.suffix.hex
}

resource "local_file" "manifest" {
  filename = "${path.module}/manifest.txt"
  content  = "suffix=${random_id.suffix.hex}\n"
}

data "local_file" "manifest" {
  filename = local_file.manifest.filename
}

output "password" {
  value     = random_password.db.result
  sensitive = true
}

output "manifest" {
  value = data.local_file.manifest.content
}
