variable "prefix" {
  type = string
}

resource "random_pet" "name" {
  prefix = var.prefix
}

resource "terraform_data" "marker" {
  input = random_pet.name.id
}

output "name" {
  value = random_pet.name.id
}
