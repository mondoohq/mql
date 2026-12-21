# Docker Cloud Provider

The `dockercloud` provider reads the configuration and security posture of a Docker organization or account:

- Docker Hub (`dockercloud.hub`): members, invites, teams, repositories and their team permissions, personal and organization access tokens, organization settings, and recent audit logs.
- Docker Sandboxes (`dockercloud.sandboxes`): the organization's AI Governance policies (network, HTTP and filesystem allowlists, and MCP policies, org-wide or per team), and the account's Cloud sandboxes and personal sandbox policies.

It does not scan container images. Use the `container` connection of the os provider for that.

`dockerhub` is an alias of the `dockercloud` connector, so `mql shell dockerhub ...` works too.

## Authentication

The provider signs in with a username and an access token, and exchanges them for a short-lived bearer token. It never reads token values from the API.

- `--user`, `-u`: your Docker ID. For an organization access token, use the organization name.
- `--token`: a personal access token (Account settings, Personal access tokens) or an organization access token (Admin Console, Access tokens).
- `--organization`: the organization to scan. Without it, the scan covers your own repositories and personal access tokens.

```shell
mql shell dockercloud --user USER --token ACCESS_TOKEN --organization ORG
```

The `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` and `DOCKERHUB_ORGANIZATION` environment variables can replace the flags. `DOCKER_USERNAME` and `DOCKER_PASSWORD`, the variables Docker's Terraform provider reads, work too.

Without a token from a flag or variable, the provider uses the Docker Hub sign-in saved by `docker login` or Docker Desktop:

```shell
docker login
mql shell dockercloud --organization ORG
```

It reads `config.json` in `$DOCKER_CONFIG` (default `~/.docker`) the way docker does: through the credential helper configured for Docker Hub (`credHelpers` or `credsStore`, such as `desktop` or `osxkeychain`), else the `auths` entry. Only the Docker Hub entry (`https://index.docker.io/v1/`) is read, and its credentials are only sent to Docker Hub. The provider never writes to docker's config. If `--user` or a username variable names a different account than the sign-in, the provider stops with an error. The organization is never taken from the sign-in; pass `--organization` to scan one.

The order is: `--token`, `DOCKERHUB_TOKEN`, `DOCKER_PASSWORD`, then the `docker login` sign-in.

> An organization owner sees every setting. AI Governance policies need the AI Governance plan, and the organization owner role, a custom role with Governance permissions, or an organization access token with the `scope-governance-policy-read` scope. Cloud sandboxes and personal policies come from the Docker Sandboxes API, which is experimental: they need a personal access token with Cloud Sandboxes access (`sandbox:use`) on an account with Cloud access enabled. Invites are readable by owners only. An organization access token without the repository list scope sees only public repositories. Personal access tokens can only be listed with a personal access token.

## Examples

Repositories that are public:

```shell
mql> dockercloud.hub.repositories.where(private == false) { name pullCount lastPushedAt }
```

Active personal access tokens without an expiry:

```shell
mql> dockercloud.hub.personalAccessTokens.where(active && expiresAt == null) { label scopes lastUsedAt }
```

Organization settings:

```shell
mql> dockercloud.hub.organization { imageAccessManagementEnabled registryAccessManagementEnabled publicRepositoriesDisabled defaultRepositoryVisibility }
```

Owners, and the teams each member belongs to:

```shell
mql> dockercloud.hub.organization.members { username role isGuest teams { name } }
```

Team permissions on each repository:

```shell
mql> dockercloud.hub.repositories { name teamPermissions { team.name permission } }
```

Organization access tokens that never expire, with the member who created them:

```shell
mql> dockercloud.hub.organization.accessTokens.where(active && expiresAt == null) { label createdBy.username lastUsedAt }
```

Audit log entries by actors who are no longer members:

```shell
mql> dockercloud.hub.organization.auditLog.where(actor == null) { createdAt action actorName }
```

AI Governance policies that apply to only some teams, with their rules:

```shell
mql> dockercloud.sandboxes.organizationPolicies.where(orgWide == false) { name type teams { name } rules { decision actions resources } }
```

Organization network rules that allow every destination:

```shell
mql> dockercloud.sandboxes.organizationPolicies.where(domain == "network") { name rules.where(decision == "allow" && resources.contains("**")) { name } }
```

Running Cloud sandboxes whose network policy allows everything:

```shell
mql> dockercloud.sandboxes.sandboxes.where(status == "running" && networkPolicyMode == "allow_all") { displayName kits }
```

Personal policies that govern every sandbox of the account:

```shell
mql> dockercloud.sandboxes.personalPolicies.where(enabled && appliesTo == "all_sandboxes") { name rules { decision actions targets } }
```

## Notes

- SSO enforcement is not exposed by any Docker Hub API, so it is not modeled. Changes to it appear in `dockercloud.hub.organization.auditLog` as `sso.connection.enforcement_toggle`.
- `teamPermissions` makes one request per team for each repository, and only when queried.
- `auditLog` covers the last 30 days, up to 1,000 events. A longer log is cut to the newest 1,000 with a warning.
- Requests that Docker Hub rate-limits (429) are retried after the wait it asks for, up to 60 seconds per request. 502, 503 and 504 answers are retried twice.
- AI Governance policies come from https://docs.docker.com/reference/api/ai-governance/latest/ on the Docker Hub API host. A Cedar policy's text is in `cedarPolicy`; an allowlist policy's rules are read with one request per policy, and only when queried.
- Cloud sandboxes and personal policies come from the Docker Sandboxes API (https://docs.docker.com/reference/api/sandboxes/latest/, `https://public-api.docker.com`), which answers for the authenticated account only. It does not list the sandboxes of an organization's members. The network policy of a sandbox is read with one request per sandbox, and only when queried. Kit arguments are never read, since they can carry secrets.
