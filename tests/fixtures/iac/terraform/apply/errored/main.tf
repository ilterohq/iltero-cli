# The change/ configuration plus one resource whose creation fails, one that
# depends on it and so is never attempted, and one that does not.


resource "random_id" "suffix" {
  byte_length = 3
}


resource "random_id" "new_name" {
  byte_length = 2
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

resource "local_file" "unwritable" {
  filename = "/nonexistent-iltero-capture/out.txt"
  content  = "x"
}

resource "terraform_data" "after_unwritable" {
  input      = "never"
  depends_on = [local_file.unwritable]
}

resource "terraform_data" "independent" {
  input = "applied"
}
