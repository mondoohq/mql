# Doppler Provider

The `doppler` provider queries the access posture of a Doppler workplace:
who can reach which secrets, through which tokens, and where secrets are
synced to. It covers users, groups, workplace and project roles, service
accounts and their API tokens, projects, environments, configs, service tokens,
trusted IP ranges, integrations and syncs, and a bounded window of the activity
log.

The provider never reads secret values. Secrets are listed by name only, through
the Doppler endpoint that returns names without values. Token values are never
read either: the API returns them only when a token is created.

## Authentication

The provider authenticates with a Doppler API token. Use a personal token or a
service account token with read access to the workplace: a service token is
scoped to a single config and cannot list the workplace.

Arguments:

- `--token` - the Doppler API token. If omitted, the provider reads the
  `DOPPLER_TOKEN` environment variable.

```shell
mql shell doppler --token TOKEN
DOPPLER_TOKEN=TOKEN mql shell doppler
```

> Create a service account in the Doppler dashboard under **Team** >
> **Service Accounts**, give it a read-only workplace role (for example
> Viewer), and generate an API token for it.

## Workload identity federation

On the Team and Enterprise plans, a service account can sign in with an OIDC
token that the workload already holds (GitHub Actions, GitLab CI, CircleCI, a
Kubernetes service account token) instead of a static API token. The provider
sends the OIDC token and the identity ID to `POST /v3/auth/oidc` and uses the
short-lived service account token it gets back.

Arguments:

- `--identity` - the ID of the service account identity.
- `--identity-token-file` - path to a file with the OIDC token. The file is read
  again for every exchange, so a CI system or Kubernetes can rotate it.

`--token` cannot be combined with these flags. `DOPPLER_TOKEN` in the
environment is ignored when they are set.

The provider exchanges the OIDC token again a minute before the service account
token's `expires_at`, or once after the API rejects it with a 401.

### Set up the identity in Doppler

1. Open the service account in the Doppler dashboard (**Team** > **Service
   Accounts**) and give it a read-only workplace role, for example Viewer.
2. Under **Service Account Identities**, choose **New Identity** and select
   the OIDC provider, or enter its discovery URL.
3. Set the audience and subject claims that Doppler checks. Both are
   required. For GitHub Actions the subject looks like
   `repo:<owner>/<repo>:ref:refs/heads/main`.
4. Copy the identity ID that Doppler shows. It is not a secret.

See [Service Account Identities](https://docs.doppler.com/docs/service-account-identities)
and the [OIDC auth endpoint](https://docs.doppler.com/reference/auth-oidc).

### GitHub Actions

The job requests an OIDC token for the audience configured on the identity and
writes it to a file:

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - name: Get OIDC token
        run: |
          curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://github.com/my-org" \
            | jq -r .value > "$RUNNER_TEMP/doppler-oidc-token"
      - name: Scan Doppler
        run: |
          cnspec scan doppler \
            --identity 00000000-0000-0000-0000-000000000000 \
            --identity-token-file "$RUNNER_TEMP/doppler-oidc-token"
```

A GitHub OIDC token is valid for a few minutes. A scan that runs longer than
the service account token needs a fresh OIDC token in the file when the
provider exchanges again.

### Command line

```shell
mql shell doppler --identity IDENTITY_ID --identity-token-file /path/to/oidc-token
```

## Usage

Open an interactive shell:

```shell
mql shell doppler
```

Scan the workplace:

```shell
cnspec scan doppler
```

## Examples

**No service token has write access to a production config**

```shell
mql> doppler.projects.all(configs.where(environment.slug == "prd").all(serviceTokens.none(access == "read/write")))
```

**Every token expires**

```shell
mql> doppler.projects.all(configs.all(serviceTokens.all(expiresAt != null)))
mql> doppler.serviceAccounts.all(apiTokens.all(expiresAt != null))
```

**Every config is locked**

```shell
mql> doppler.projects.all(configs.all(locked == true))
```

**No config is readable from any IP address**

```shell
mql> doppler.projects.all(configs.none(trustedIps.contains("0.0.0.0/0")))
```

**Project members with a role on every environment**

```shell
mql> doppler.projects { members.where(accessAllEnvironments == true) { type slug role.identifier } }
```

**Users who are not in any group, with their direct project access**

```shell
mql> doppler.users.where(groups.length == 0) { email projectMemberships { project.slug role.identifier } }
```

**Activity of a user**

```shell
mql> doppler.activityLogs.where(actorEmail == "alice@example.com") { createdAt text }
```

**Secret names in a config**

```shell
mql> doppler.config(projectSlug: "backend", name: "prd") { secrets { name } }
```

## Resources

The resource reference is generated from the comments in
[`resources/doppler.lr`](resources/doppler.lr).

## Limits

- The Doppler API returns a secret's visibility (masked, unmasked or
  restricted) and its note only together with its value, so neither is modeled.
- The API exposes no workplace security settings (SAML enforcement, two-factor
  requirements) and no last-seen time for workplace users.
- `activityLogs` reads the 100 most recent entries in one request and logs a
  warning when the window is full.
