# ADR-202612180544: A provider for Bitbucket Cloud

## Status

Proposed. Date: 2026-12-18. Deciders: mql provider owners.

## Context

mql reads GitHub organizations and repositories (`github`), GitLab groups and
projects (`gitlab`) and Azure DevOps organizations (`azuredevops`). It cannot
read Bitbucket Cloud. A Bitbucket workspace carries the same posture questions
as the others: which repositories are public, who may push to or merge into a
protected branch, which deploy keys and webhooks reach into a repository,
which Pipelines variables hold credentials in the clear, and who holds admin
on a repository, a project or the workspace.

The `atlassian` provider's connector described itself as covering "Jira,
Confluence or Bitbucket", but it has no Bitbucket connection type and no
Bitbucket resource. Bitbucket Cloud is a separate API
(`api.bitbucket.org/2.0`) with its own credentials, so it does not fit the
`atlassian` provider's site-and-admin-token model.

Bitbucket Cloud has no official Go SDK. It publishes a Swagger 2.0 description
of the REST API at `https://api.bitbucket.org/swagger.json`.

## Decision

Add a `bitbucket` provider, connector `bitbucket`, whose asset is one
workspace (platform `bitbucket-workspace`, family `bitbucket`, platform id
`//platformid.api.mondoo.app/runtime/bitbucket/workspace/<slug>`).

**Client.** A small hand-written `net/http` client in
`providers/bitbucket/connection/client.go` covers only the read endpoints the
schema needs. Every list walks Bitbucket's `next` links. The walker refuses a
`next` URL on another scheme or host, and the transport attaches credentials
only to requests for `api.bitbucket.org`, so a steered page or a redirect never
carries the token elsewhere. Response bodies are capped at 10 MB.

**Errors (ADR 046).** The client classifies a failed call by its status: 401
is `Unauthenticated`, 403 `Forbidden`, 429 `TooManyRequests` (with the
`Retry-After` hint), 5xx `Unavailable`. A 404 is `ErrNotFound`, which the
resources treat as a genuine absence only where the endpoint means that
(a repository without a Pipelines configuration, a group deleted between two
reads); everywhere else it fails the read. Every other status stays
unclassified.

**Authentication.** Either a workspace, project or repository Access Token
(`--token`, `BITBUCKET_TOKEN`, sent as a bearer token), or an Atlassian
account email and API token with Bitbucket scopes (`--email` and
`--api-token`, `BITBUCKET_EMAIL` and `BITBUCKET_API_TOKEN`, sent as HTTP Basic
auth). Bitbucket switched App Passwords off in June 2026, and the API token is
their replacement on the Basic auth path. `--workspace` or
`BITBUCKET_WORKSPACE` selects the workspace. Connect verifies the credentials
by reading the workspace.

**Resource model.** Names, attributes and nesting follow the community
Terraform provider `DrFaust92/bitbucket`, the most used and maintained
Bitbucket Cloud provider in the Terraform Registry (no official one exists),
adapted to mql conventions: camelCase, typed references instead of raw ids or
slugs, and never a secret value.

| mql resource | Terraform resource or data source |
|---|---|
| `bitbucket.workspace` | `data.bitbucket_workspace` |
| `bitbucket.project` | `bitbucket_project` |
| `bitbucket.repository` | `bitbucket_repository` |
| `bitbucket.repository.branchRestriction` | `bitbucket_branch_restriction` |
| `bitbucket.repository.deployment` | `bitbucket_deployment` |
| `bitbucket.pipelineVariable` | `bitbucket_repository_variable`, `bitbucket_workspace_variable`, `bitbucket_deployment_variable` |
| `bitbucket.repository.webhook` | `bitbucket_hook` |
| `bitbucket.workspace.webhook` | `bitbucket_workspace_hook` |
| `bitbucket.deployKey` | `bitbucket_deploy_key` |
| `bitbucket.group` | `bitbucket_group`, `bitbucket_group_membership`, `data.bitbucket_group_members` |
| `bitbucket.member` | `data.bitbucket_workspace_members`; with `permission`, `bitbucket_repository_user_permission` and `bitbucket_project_user_permission` |
| `bitbucket.group` read through `groupPermissions` | `bitbucket_repository_group_permission`, `bitbucket_project_group_permission` |
| `bitbucket.repository.defaultReviewers` | `bitbucket_default_reviewers` |

A user or group read through a permission listing carries the granted level
in `permission`, and its cache key includes that level, so the same account
read under two grants never reports the level of the other.

Group membership and a group's workspace default permission come from
Bitbucket's 1.0 groups endpoint, because API 2.0 has no endpoint that lists a
group's members. The client reads it once per workspace per scan.

**Secrets.** Pipelines variable values are not decoded at all, so an
unsecured variable's value never reaches a field. Webhook secrets are
write-only in the API and modeled only as `secretSet`.

## Security implications

The provider only reads. The credential stays in memory, goes only to
`api.bitbucket.org`, and is never logged. A scan needs read scopes on the
workspace, projects, repositories, Pipelines and webhooks; a missing scope
surfaces as a `Forbidden` field error rather than an empty list, so a check
over that field fails instead of passing on data that was never read.

## Performance implications

One call per list, 100 records per page. Per-repository sub-resources
(branch restrictions, deploy keys, webhooks, variables, permissions) are
fetched only when queried, so a policy that reads one of them costs one call
per repository. The 1.0 groups list is memoized per workspace.

## Consequences

### Positive

- Bitbucket Cloud workspaces can be scanned with the same kind of checks as
  GitHub, GitLab and Azure DevOps.
- Results map one to one onto the Terraform provider's resources.

### Negative

- The hand-written client must follow API changes by hand.
- The 1.0 groups endpoint may be retired; `bitbucket.group.members`,
  `autoAdd` and the workspace default `permission` would then fail with an
  error rather than return a wrong answer.

### Follow-up

- Discovery of repositories as their own assets
  (`bitbucket-repository`, with Terraform and Kubernetes manifest children
  as in `github` and `gitlab`).
- Project-level branch restrictions, branching models and project default
  reviewers.

## Alternatives considered

### Model Bitbucket inside the `atlassian` provider

Rejected. Bitbucket Cloud's API host, credentials and object model share
nothing with Jira, Confluence and the Atlassian admin API that the
`atlassian` provider reads.

### Generate the client from `swagger.json`

Rejected for now. The spec is Swagger 2.0 and describes the whole API, while
the provider reads about twenty endpoints; a generated client would add a
large vendored package and still need hand-written pagination and host
pinning.

### Use a community Go client

Rejected. None is maintained against the current API, and the provider needs
control over pagination, credential scoping and error classification.
