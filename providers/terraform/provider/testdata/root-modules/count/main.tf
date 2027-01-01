resource "null_resource" "counted" {
  count = 2
}

resource "random_pet" "each" {
  for_each = toset(["alpha", "beta"])
}

module "counted" {
  source = "./mod"
  count  = 2
}

module "keyed" {
  source   = "./mod"
  for_each = toset(["a.b", "c]d"])
}

module "none" {
  source = "./mod"
  count  = 0
}
