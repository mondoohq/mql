terraform {
  required_providers {
    null = {
      source  = "hashicorp/null"
      version = "3.2.4"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.7.2"
    }
  }
  backend "local" {
    path = "state/terraform.tfstate"
  }
}

resource "null_resource" "first" {}

resource "random_pet" "name" {
  length = 2
}

resource "terraform_data" "marker" {
  input = random_pet.name.id
}

data "null_data_source" "values" {
  inputs = {
    name = "one"
  }
}

check "name_is_set" {
  data "null_data_source" "scoped" {
    inputs = {
      name = "scoped"
    }
  }

  assert {
    condition     = data.null_data_source.scoped.outputs["name"] == "scoped"
    error_message = "name is not set"
  }
}
