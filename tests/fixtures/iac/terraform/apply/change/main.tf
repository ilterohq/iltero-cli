# The change applied on top of create/: an update, a replacement, a deletion,
# a rename, a resource taken out of management, an import, and a module
# instance removed.

resource "random_id" "suffix" {
  byte_length = 3
}

moved {
  from = random_id.old_name
  to   = random_id.new_name
}

resource "random_id" "new_name" {
  byte_length = 2
}

removed {
  from = random_id.kept_outside
  lifecycle {
    destroy = false
  }
}

import {
  to = random_id.imported
  id = "AAECAw"
}

resource "random_id" "imported" {
  byte_length = 4
}

resource "random_password" "db" {
  length = 24
}

resource "terraform_data" "config" {
  input = "v2"
}

module "svc" {
  source   = "./modules/svc"
  for_each = toset(["api"])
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
