resource "terraform_data" "x" { input = "a" }
check "always_fails" {
  assert {
    condition     = terraform_data.x.id == "nope"
    error_message = "check failed"
  }
}
