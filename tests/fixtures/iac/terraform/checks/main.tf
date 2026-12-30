resource "terraform_data" "example" {
  input = "hello"
  lifecycle {
    postcondition {
      condition     = self.output == "hello"
      error_message = "output must be hello"
    }
  }
}

check "greeting" {
  assert {
    condition     = terraform_data.example.output == "hello"
    error_message = "greeting is wrong"
  }
}
