data "null_data_source" "x" {
  inputs = {
    level = "b"
  }
}

resource "terraform_data" "in_b" {}
