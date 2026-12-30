variable "i" {
  type = number
}

resource "terraform_data" "a" {
  input = var.i
}

resource "terraform_data" "b" {
  input = terraform_data.a.output
}

module "n" {
  source = "./n"
  count  = 2
}
