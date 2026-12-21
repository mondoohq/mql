# MongoDB Atlas Provider

Query the security posture of a MongoDB Atlas organization and its projects.

## Connection model

Atlas has a two-level hierarchy that the provider spans:

- **Organization** is the entry point. Connecting to it exposes organization-wide
  security settings and identity, and discovers every project as a child asset.
- **Project** (also called a group) holds the operational security surface:
  clusters, database users, network access, encryption, auditing, private
  endpoints, and cloud-provider access.

Connecting to an organization therefore fans out into one asset per project,
each scanned against the same Atlas Admin API with a project scope. A single
project can also be connected directly with `--project-id`.

## Authentication

The provider uses the official `atlas-sdk-go` unified auth, with two options:

### Programmatic API key (recommended)

A public/private API key pair (HTTP Digest). Grant the key organization
read-only access to audit the whole organization.

```shell
mql shell mongodbatlas \
  --org-id <org-id> \
  --public-key <public-key> \
  --private-key <private-key>
```

### Service account (OAuth2)

```shell
mql shell mongodbatlas \
  --org-id <org-id> \
  --client-id <client-id> \
  --client-secret <client-secret>
```

### Environment variables

Any flag can be supplied through its environment variable instead. These are
the names the MongoDB Atlas Terraform provider and the atlas CLI read:

| Flag | Environment variables |
|---|---|
| `--org-id` | `MONGODB_ATLAS_ORG_ID`, `MCLI_ORG_ID` |
| `--project-id` | `MONGODB_ATLAS_PROJECT_ID`, `MCLI_PROJECT_ID` |
| `--public-key` | `MONGODB_ATLAS_PUBLIC_KEY`, `MONGODB_ATLAS_PUBLIC_API_KEY`, `MCLI_PUBLIC_API_KEY` |
| `--private-key` | `MONGODB_ATLAS_PRIVATE_KEY`, `MONGODB_ATLAS_PRIVATE_API_KEY`, `MCLI_PRIVATE_API_KEY` |
| `--client-id` | `MONGODB_ATLAS_CLIENT_ID`, `MCLI_CLIENT_ID` |
| `--client-secret` | `MONGODB_ATLAS_CLIENT_SECRET`, `MCLI_CLIENT_SECRET` |
| `--profile` | `MONGODB_ATLAS_PROFILE`, `MCLI_PROFILE` |

### atlas CLI profiles

Without an API key or service account from flags or the environment, the
provider reads the profile that the [atlas CLI](https://www.mongodb.com/docs/atlas/cli/)
saved in its `config.toml`:

- macOS: `~/Library/Application Support/atlascli/config.toml`
- Linux: `$XDG_CONFIG_HOME/atlascli/config.toml` (default `~/.config/atlascli/config.toml`)
- Windows: `%AppData%\atlascli\config.toml`

The profile is `--profile`, else `MONGODB_ATLAS_PROFILE` (or `MCLI_PROFILE`),
else the only profile in the file, else `default`. A profile you name that does
not exist or has no credentials is an error.

A profile can hold a service account, an API key, or the login of
`atlas auth login`. The access token of a login is used while it is valid; once
it expires, run any atlas command (such as `atlas projects list`) to refresh
it, or `atlas auth login` again. The profile's `org_id` is used when `--org-id`
is not set.

The credentials of a profile are only sent to the API host of that profile:
its `ops_manager_url`, `https://cloud.mongodbgov.com` for the `cloudgov`
service, otherwise `https://cloud.mongodb.com`.

When the operating system has a keyring, the atlas CLI stores the secrets
there instead of in `config.toml`. The provider does not read the keyring;
pass the credentials with flags or environment variables in that case.

```shell
atlas auth login --profile work
mql shell mongodbatlas --profile work
```

Precedence: flags, then environment variables, then the atlas CLI profile.

The organization id is derived automatically from the accessible organizations
when `--org-id` is omitted.

## Discovery

Discovery is controlled with `--discover`:

- `auto` / `all` (default) discovers every project.
- `projects` is the explicit project target.

## Examples

Organization plane:

```shell
# Organizations that do not require multi-factor authentication
mql shell mongodbatlas --org-id <id> --public-key <pub> --private-key <priv> \
  -c "mongodbatlas.multiFactorAuthRequired"

# API keys and their roles
cnspec run mongodbatlas ... -c "mongodbatlas.apiKeys { publicKey roles }"
```

Project plane (run against a discovered project asset):

```shell
# Clusters without customer-managed encryption at rest
cnspec run mongodbatlas --project-id <id> --public-key <pub> --private-key <priv> \
  -c "mongodbatlas.clusters.where(encryptionAtRestProvider == 'NONE')"

# Database users authenticating with SCRAM passwords rather than X.509 or IAM
cnspec run mongodbatlas ... \
  -c "mongodbatlas.databaseUsers.where(x509Type == 'NONE' && awsIAMType == 'NONE')"

# Open IP access list entries
cnspec run mongodbatlas ... \
  -c "mongodbatlas.ipAccessList.where(cidrBlock == '0.0.0.0/0')"
```
