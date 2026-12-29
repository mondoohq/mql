resource "terraform_data" "inner" {}

data "null_data_source" "inner" {
  inputs = {
    x = "y"
  }
}
