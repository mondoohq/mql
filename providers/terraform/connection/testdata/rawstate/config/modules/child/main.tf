resource "terraform_data" "in_child" {
  input = "child"
}

module "leaf" {
  for_each = toset(["x", "y"])
  source   = "../leaf"
  name     = each.key
}
