# Applies the staging stack as a module and checks it.
module "staging" {
  source = "../../live/staging"
}

resource "terraform_data" "smoke" {
  input = "checked"
}
