variable "name" {
  type    = string
  default = "module"
}

resource "terraform_data" "this" {
  input = var.name
}
