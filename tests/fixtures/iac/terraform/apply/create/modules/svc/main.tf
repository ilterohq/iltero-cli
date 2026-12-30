variable "name" {
  type = string
}

variable "suffix" {
  type = string
}

resource "terraform_data" "instance" {
  count = 2
  input = "${var.name}-${var.suffix}-${count.index}"
}

output "ids" {
  value = terraform_data.instance[*].id
}
