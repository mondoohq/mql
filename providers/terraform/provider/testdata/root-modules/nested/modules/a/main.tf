module "b" {
  source = "../b"
}

resource "random_pet" "in_a" {}
