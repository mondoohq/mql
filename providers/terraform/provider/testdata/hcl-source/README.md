# Fixtures for --hcl-source and --workspace

Measured on 2026-12-29 with the official release binaries, Terraform v1.17.3
(`terraform/`) and OpenTofu v1.13.11 (`opentofu/`), on linux_amd64. Each tool
ran in its own copy of the layout below: one root module, `live/prod`, that
calls the local module `modules/pet`, with the local backend. In `live/prod`:

    init
    apply -auto-approve          ; show -json > state-default.json
    workspace new staging
    apply -auto-approve          ; show -json > state-staging.json
    plan -out=plan.bin           ; show -json plan.bin > plan-staging.json

The files are the tools' output, unedited.
