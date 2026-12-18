# Docker Hub Provider

The `dockerhub` provider reads the configuration and security posture of a Docker Hub organization or account: members, invites, teams, repositories and their team permissions, personal and organization access tokens, organization settings, and recent audit logs. It does not scan container images. Use the `container` connection of the os provider for that.

## Authentication

The provider signs in with a username and an access token, and exchanges them for a short-lived bearer token. It never reads token values from the API.

- `--user`, `-u`: your Docker ID. For an organization access token, use the organization name.
- `--token`: a personal access token (Account settings, Personal access tokens) or an organization access token (Admin Console, Access tokens).
- `--organization`: the organization to scan. Without it, the scan covers your own repositories and personal access tokens.

```shell
mql shell dockerhub --user USER --token ACCESS_TOKEN --organization ORG
```

The `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` and `DOCKERHUB_ORGANIZATION` environment variables can replace the flags.

> An organization owner sees every setting. Invites are readable by owners only. An organization access token without the repository list scope sees only public repositories. Personal access tokens can only be listed with a personal access token.

## Examples

Repositories that are public:

```shell
mql> dockerhub.repositories.where(private == false) { name pullCount lastPushedAt }
```

Active personal access tokens without an expiry:

```shell
mql> dockerhub.personalAccessTokens.where(active && expiresAt == null) { label scopes lastUsedAt }
```

Organization settings:

```shell
mql> dockerhub.organization { imageAccessManagementEnabled registryAccessManagementEnabled publicRepositoriesDisabled defaultRepositoryVisibility }
```

Owners, and the teams each member belongs to:

```shell
mql> dockerhub.organization.members { username role isGuest teams { name } }
```

Team permissions on each repository:

```shell
mql> dockerhub.repositories { name teamPermissions { team.name permission } }
```

Organization access tokens that never expire, with the member who created them:

```shell
mql> dockerhub.organization.accessTokens.where(active && expiresAt == null) { label createdBy.username lastUsedAt }
```

Audit log entries by actors who are no longer members:

```shell
mql> dockerhub.organization.auditLog.where(actor == null) { createdAt action actorName }
```

## Notes

- SSO enforcement is not exposed by any Docker Hub API, so it is not modeled. Changes to it appear in `dockerhub.organization.auditLog` as `sso.connection.enforcement_toggle`.
- `teamPermissions` makes one request per team for each repository, and only when queried.
- `auditLog` covers the last 30 days, up to 1,000 events. A longer log is cut to the newest 1,000 with a warning.
- Requests that Docker Hub rate-limits (429) are retried after the wait it asks for, up to 60 seconds per request. 502, 503 and 504 answers are retried twice.
