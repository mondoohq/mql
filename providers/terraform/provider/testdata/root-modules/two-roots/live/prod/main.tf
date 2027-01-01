module "app" {
  source = "../../modules/app"
  name   = "prod"
}

resource "null_resource" "prod_only" {}
