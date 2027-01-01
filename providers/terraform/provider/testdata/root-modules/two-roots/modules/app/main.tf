variable "name" {
  type = string
}

resource "terraform_data" "app" {
  input = var.name
}

data "null_data_source" "settings" {
  inputs = {
    name = var.name
  }
}
