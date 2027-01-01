module "a" {
  source = "./modules/a"
}

resource "null_resource" "root" {}
