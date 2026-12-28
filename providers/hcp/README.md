# HashiCorp Cloud Platform (HCP) provider

Query the security posture of an HCP organization: its projects, IAM, and the
Vault, Consul and Boundary clusters, Packer registries and Waypoint
applications in them.

```shell
mql shell hcp --client-id <id> --client-secret <secret>
mql shell hcp --project-id <project-id> --client-id <id> --client-secret <secret>
```

## Authentication

The provider accepts one of:

- an HCP service principal: `--client-id` and `--client-secret` (or
  `HCP_CLIENT_ID` and `HCP_CLIENT_SECRET`)
- an HCP credential file: `--credential-file` (or `HCP_CRED_FILE`). Both
  kinds of file work, a service principal key written by
  `hcp iam service-principals keys create --output-cred-file` and a workload
  identity file written by `hcp iam workload-identity-providers create-cred-file`
- workload identity federation with an OIDC token file:
  `--workload-identity-provider` and `--identity-token-file`
- an HCP access token obtained elsewhere: `--access-token` (or
  `HCP_ACCESS_TOKEN`). It is sent as is and never renewed, so it must outlive
  the scan. Prefer the environment variable, since other users of the machine
  can see command line flags

Combining these is an error. When no flag selects one, the environment is read
in this order: `HCP_CLIENT_SECRET`, `HCP_CRED_FILE`, `HCP_ACCESS_TOKEN`.

## Geography

HCP runs in two geographies, `us` (the default) and `eu`. Select one with
`--geography` (or `HCP_GEOGRAPHY`); it sets the auth, API and portal hosts:

| geography | auth host | API host |
|---|---|---|
| `us` | `auth.idp.hashicorp.com` | `api.cloud.hashicorp.com` |
| `eu` | `auth.idp.eu.hashicorp.com` | `api.cloud.eu.hashicorp.com` |

```bash
cnspec shell hcp --geography eu --client-id <id> --client-secret <secret>
```

In an inventory, the geography is the connection option `geography`.

## Workload identity federation

With workload identity federation, a workload uses a token it already holds (a
GitHub Actions or GitLab CI OIDC token, a Kubernetes service account token, an
AWS, Azure or GCP identity) instead of a long-lived service principal key. HCP
checks the token against a workload identity provider on a service principal
and returns a short-lived HCP access token. See the HCP documentation:
[Workload identity federation](https://developer.hashicorp.com/hcp/docs/hcp/iam/service-principal/workload-identity-federation).

### HCP setup

1. Create a project-level service principal and give it the roles the scan
   needs (viewer on the organization or project).
2. Create a workload identity provider on it. For GitHub Actions:

   ```shell
   hcp iam workload-identity-providers create-oidc github-mql \
     --service-principal=iam/project/<project-id>/service-principal/<name> \
     --issuer=https://token.actions.githubusercontent.com \
     --conditional-access='jwt_claims.repository == "my-org/my-repo"'
   ```

   The provider's resource name is
   `iam/project/<project-id>/service-principal/<name>/workload-identity-provider/github-mql`.
   Unless you pass `--allowed-audience`, the token's audience must be this
   resource name.

### GitHub Actions

```yaml
permissions:
  id-token: write
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    env:
      HCP_WIP: iam/project/<project-id>/service-principal/<name>/workload-identity-provider/github-mql
    steps:
      - name: Get an OIDC token for HCP
        run: |
          curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$HCP_WIP" | jq -r .value > "$RUNNER_TEMP/hcp-token"
      - name: Scan HCP
        run: |
          cnspec scan hcp \
            --workload-identity-provider "$HCP_WIP" \
            --identity-token-file "$RUNNER_TEMP/hcp-token"
```

### Command line

```shell
mql shell hcp \
  --workload-identity-provider iam/project/<project-id>/service-principal/<name>/workload-identity-provider/<provider> \
  --identity-token-file /var/run/secrets/tokens/hcp
```

For AWS, Azure and GCP identities, or a token from a URL or environment
variable, write a credential file with
`hcp iam workload-identity-providers create-cred-file` and pass it:

```shell
hcp iam workload-identity-providers create-cred-file \
  iam/project/<project-id>/service-principal/<name>/workload-identity-provider/<provider> \
  --aws --output-file=cred_file.json
mql shell hcp --credential-file cred_file.json
```

The token file is read again on every exchange, so a token rotated by CI or
Kubernetes is picked up. The HCP access token is kept in memory, exchanged
again two minutes before it expires, and once more if the HCP API rejects it.
