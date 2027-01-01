module "registry" {
  source  = "vancluever/module/null"
  version = "2.0.2"
  trigger = "two"
}

resource "null_resource" "local" {}
