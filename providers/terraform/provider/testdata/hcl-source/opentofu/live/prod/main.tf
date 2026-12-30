terraform {
  backend "local" {}
  required_providers {
    random = {
      source  = "hashicorp/random"
      version = "3.7.2"
    }
  }
}

module "pet" {
  source = "../../modules/pet"
  prefix = terraform.workspace
}

resource "terraform_data" "release" {
  input = module.pet.name
}

output "workspace" {
  value = terraform.workspace
}
