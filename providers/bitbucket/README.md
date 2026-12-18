# Bitbucket Provider

The `bitbucket` provider connects to Bitbucket Cloud and inventories a
workspace: its projects, repositories, branch restrictions, deployment
environments, Pipelines variables, webhooks, deploy keys, and the members and
groups that hold access, through read-only queries against the Bitbucket
Cloud REST API 2.0. The design is recorded in
[ADR-202612180544](../../docs/adr/ADR-202612180544-bitbucket-provider.md).

The client (`connection/client.go`) is a small hand-written `net/http` client
covering only the read endpoints the schema needs. It walks every page of a
listing, sends credentials only to `api.bitbucket.org`, and classifies a
failed call by its status (401, 403, 429, 5xx) so a missing scope surfaces as
an error rather than an empty list.

`bitbucket.workspace` exposes only the security-relevant fields of the
documented `GET /workspaces/{workspace}` response: `isPrivate` and
`isPrivacyEnforced`. Two-step-verification enforcement and IP allowlists are
Atlassian Guard settings that the Bitbucket REST API does not return, so they
are not modeled.

Pipelines variable values and webhook secrets are never read.

## Prerequisites

None beyond network access to `api.bitbucket.org`.

## Authentication

Arguments:

- `--workspace` (or `BITBUCKET_WORKSPACE`): the Bitbucket workspace slug to inventory.
- `--token` (or `BITBUCKET_TOKEN`): a workspace, project or repository Access Token, sent as a Bearer token.
- `--email` (or `BITBUCKET_EMAIL`) and `--api-token` (or `BITBUCKET_API_TOKEN`): an Atlassian account email and an API token created with Bitbucket scopes, sent as HTTP Basic auth. API tokens replace App Passwords, which Bitbucket switched off in June 2026.

An Access Token takes precedence when both are configured. The token needs
read scopes for the account or workspace, projects, repositories, Pipelines
and webhooks. Reading groups and their members uses Bitbucket's 1.0 groups
API, which needs the account read scope.

```shell
mql shell bitbucket --workspace acme-corp --token <token>
```

```shell
mql shell bitbucket --workspace acme-corp --email jdoe@example.com --api-token <api-token>
```

## Usage

Open an interactive shell:

```shell
mql shell bitbucket
```

## Examples

**List repositories with their privacy and fork policy**

```shell
mql> bitbucket.workspace.repositories { fullName isPrivate forkPolicy mainBranch }
```

**Check branch restrictions on every repository**

```shell
mql> bitbucket.workspace.repositories { fullName branchRestrictions { kind branchMatchKind pattern branchType minApprovals } }
```

**Find groups that administer a repository**

```shell
mql> bitbucket.workspace.repositories { fullName groupPermissions.where(permission == "admin") { slug } }
```

**Production environments any writer can deploy to**

```shell
mql> bitbucket.workspace.repositories { fullName deployments.where(stage == "Production" && adminOnly == false) { name } }
```

**Unsecured Pipelines variables whose name looks like a credential**

```shell
mql> bitbucket.workspace.repositories { fullName pipelineVariables.where(secured == false && key == /(?i)(token|secret|password|key)/) { key } }
```

## Resources

See the generated resource reference for `bitbucket.*`, derived from
`providers/bitbucket/resources/bitbucket.lr`.

## Troubleshooting

- `a Bitbucket workspace is required`: set `BITBUCKET_WORKSPACE` or pass `--workspace`.
- `Bitbucket credentials are required`: set `BITBUCKET_TOKEN`, or both `BITBUCKET_EMAIL` and `BITBUCKET_API_TOKEN`.
- A `401` from the API during connect means the token was rejected; create a new one.
- A `403` on a field means the token lacks the scope that field's endpoint needs.
