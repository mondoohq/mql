variable "env" {
  type = string
}

resource "terraform_data" "app" {
  input = var.env
}
