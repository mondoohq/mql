# Buildkite Provider

Query the configuration and security posture of a Buildkite organization: who
can sign in and how (two-factor authentication, single sign-on, the API IP
allowlist), which teams can reach which pipelines, what triggers a pipeline's
builds (including pull requests from forks), which clusters, queues and agent
tokens register agents, which agents are connected and at what version, and
which API access tokens can reach the organization.

The provider reads metadata only. Token values, webhook URLs, environment
variable values and step commands are never read into a resource.

## Prerequisites

A Buildkite API access token, created under **Personal Settings > API Access
Tokens**, and the slug of the organization to scan.

Grant the token access to the organization, GraphQL access, and these read
scopes:

| Scope                | Read                                         |
| -------------------- | -------------------------------------------- |
| `read_organizations` | the organization                             |
| `read_teams`         | teams, team members, team pipeline access     |
| `read_pipelines`     | pipelines and pipeline schedules             |
| `read_clusters`      | clusters, queues, cluster agent tokens       |
| `read_agents`        | connected agents                             |
| `read_suites`        | Test Engine suites                           |
| GraphQL              | security settings, SSO providers, members, unclustered agent tokens, API access tokens, rules |

Some GraphQL fields (SSO providers, API access tokens, member security) are
visible only to organization administrators. A field the token may not read
returns an error, never a value that looks like a setting is off.

## Authentication

Arguments:

- `--token` - the Buildkite API access token.
- `--organization` - the slug of the organization to scan.

```shell
# flags
mql shell buildkite --organization acme --token TOKEN

# environment variables
export BUILDKITE_API_TOKEN=TOKEN
export BUILDKITE_ORGANIZATION_SLUG=acme
mql shell buildkite
```

The provider reads the variables that the
[bk CLI](https://github.com/buildkite/cli) and the Buildkite Terraform provider
read. Each value comes from the first source that has it:

| Value        | Sources, in order                                                                                    |
| ------------ | ---------------------------------------------------------------------------------------------------- |
| organization | `--organization`, `BUILDKITE_ORGANIZATION_SLUG`, `BUILDKITE_ORGANIZATION`, the bk CLI's selected organization (`bk use`) |
| token        | `--token`, `BUILDKITE_API_TOKEN`, the token the bk CLI saved for that organization in `bk.yaml`       |

The bk CLI's config is `$XDG_CONFIG_HOME/bk.yaml`, `%AppData%\Buildkite CLI\bk.yaml`
on Windows, or `~/.config/bk.yaml`. Only older bk releases saved tokens there;
current releases keep them in the OS credential store, which the provider does
not read, so set `BUILDKITE_API_TOKEN` or pass `--token` with them. The
provider uses the token saved for the organization it scans, never the token
of another organization, and sends it only to `api.buildkite.com` and
`graphql.buildkite.com`.

## Examples

```coffee
# Two-factor authentication and single sign-on are enforced
buildkite.organization { twoFactorRequired == true  ssoEnabled == true }

# Public pipelines
buildkite.organization.pipelines.where(visibility == "public") { slug repository }

# Pipelines that build pull requests from forks
buildkite.organization.pipelines.where(buildPullRequestForks == true) { slug repository }

# Connected agents older than a given version
buildkite.organization.agents.where(semver(version) < semver("3.80.0")) { name hostname version }

# Unclustered agent tokens that are still active
buildkite.organization.agentTokens.where(revoked == false) { description createdAt }

# Cluster agent tokens without an IP allowlist or an expiry
buildkite.organization.clusters { agentTokens.where(allowedIpAddresses == empty || expiresAt == null) { description } }

# Admins without two-factor authentication
buildkite.organization.members.where(role == "ADMIN" && twoFactorEnabled == false) { email }

# Members who own API access tokens that never expire
buildkite.organization.members.where(apiAccessTokens.any(expiresAt == null)) { email }

# Agents that are not in a cluster
buildkite.organization.agents.where(cluster == null) { name tags }

# The token this scan authenticates with and its owner
buildkite.currentToken { scopes expiresAt owner.email }
```
