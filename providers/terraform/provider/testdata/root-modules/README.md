# Root module fixtures

Configurations whose root modules, module calls and block addresses are
compared with what Terraform and OpenTofu report for them.

| Directory | What it covers |
|---|---|
| `one-root` | one root module: resources, data sources, a data source inside a `check` block, a `.tf.json` file and an override file |
| `two-roots` | `live/prod` and `live/staging` both call `modules/app`, under different names |
| `nested` | a module that calls a module (`module.a.module.b`) |
| `count` | `count` and `for_each` on resources and module calls, string keys holding `.` and `]`, a module call with `count = 0` |
| `registry` | a registry module (`vancluever/module/null` 2.0.2, MIT) without `init` |
| `registry-init-terraform` | the same after `terraform init` |
| `registry-init-tofu` | the same after `tofu init` |
| `module-repo` | a module repository: the module at the top, an example that calls it, and a module nothing calls |
| `pinned-roots` | `live/prod` and `live/staging` call `modules/app`; `tests/smoke` applies `live/staging` as a module; `modules/vpc` is called by nothing. The default rule misses `live/staging` and takes `tests/smoke` and `modules/vpc`; `--root-modules live/prod,live/staging` names the real ones. Plans for all four directories |

`plans/terraform/` and `plans/tofu/` hold the `show -json` output of a saved
plan for each root module, named after its directory (`/` replaced by `_`).

## How they were made

On 2026-12-29, on linux_amd64, with the official release binaries, whose
SHA256 sums were checked against the published `SHA256SUMS` files:

- Terraform v1.17.3 (releases.hashicorp.com)
- OpenTofu v1.13.14 (github.com/opentofu/opentofu releases)

Providers used: `hashicorp/null` and `hashicorp/random` (`one-root` pins null
3.2.4 and random 3.7.2; the others took the latest, null 3.3.2 and random
3.9.1) and the built-in `terraform_data`. None needs credentials.

For each root module, in a copy of the fixture:

```bash
terraform init -input=false
terraform plan -input=false -out=plan.bin
terraform show -json plan.bin | python3 -m json.tool --indent 2 > plans/terraform/<root>.json
```

and the same with `tofu` into `plans/tofu/`. The `registry` plans were made in
the initialized copies.

`registry-init-terraform` and `registry-init-tofu` keep `.terraform.lock.hcl`
and `.terraform/modules/modules.json`, which the scan reads, and the module's
`.tf` files under `.terraform/modules/registry` (including its
`examples/basic`), which the scan must not read: the tests check that they add
no root module and no block. The module's `.git` directory, `README.md` and
`CHANGELOG.md`, and `.terraform/providers`, were removed.
