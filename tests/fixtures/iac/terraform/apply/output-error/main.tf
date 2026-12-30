resource "terraform_data" "x" { input = "a" }
output "bad" { value = tonumber(terraform_data.x.id) }
