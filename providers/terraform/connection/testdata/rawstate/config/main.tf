terraform {
  required_providers {
    null   = { source = "hashicorp/null" }
    random = { source = "hashicorp/random" }
    local  = { source = "hashicorp/local" }
  }
}

provider "random" {
  alias = "second"
}

variable "generation" {
  type    = string
  default = "1"
}

resource "null_resource" "counted" {
  count = 2
  triggers = {
    n = count.index
  }
}

resource "random_pet" "each" {
  for_each = toset(["a", "with space", "q\"uote"])
  keepers = {
    key = each.key
  }
}

resource "random_pet" "aliased" {
  provider = random.second
}

resource "terraform_data" "plain" {
  input      = "plain"
  depends_on = [null_resource.counted]
}

resource "terraform_data" "replaced" {
  input            = var.generation
  triggers_replace = var.generation

  lifecycle {
    create_before_destroy = true
  }

  # Fails for every generation but the first, so a replacement leaves the
  # new object tainted and the old one deposed.
  provisioner "local-exec" {
    command = "test ${var.generation} = 1"
  }
}

data "local_file" "input" {
  filename = "${path.module}/input.txt"
}

module "child" {
  source = "./modules/child"
}

module "counted" {
  count  = 1
  source = "./modules/leaf"
  name   = "counted"
}

output "pet" {
  value = random_pet.each["a"].id
}

output "marked_sensitive" {
  value     = "not a secret"
  sensitive = true
}

output "keys" {
  value = { for k, v in random_pet.each : k => v.id }
}

module "wrapper" {
  source = "./modules/wrapper"
}
