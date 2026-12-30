resource "terraform_data" "fast" { input = "a" }
resource "terraform_data" "slow" {
  input = "b"
  provisioner "local-exec" { command = "sleep 30" }
}
resource "terraform_data" "after" {
  input      = "c"
  depends_on = [terraform_data.slow]
}
