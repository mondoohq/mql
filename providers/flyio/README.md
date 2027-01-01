# Fly.io Provider

The `flyio` provider inventories the configuration and security posture of a Fly.io organization: its members and their roles, limited-access tokens, WireGuard peers, and every app with its machines, volumes, IP addresses, TLS certificates and secret names. It reads the Fly Machines REST API (`api.machines.dev`) and the Fly GraphQL API (`api.fly.io/graphql`). All requests are read-only.

The provider never reads a secret value. App secrets are listed by name and digest, tokens by their metadata, and machine environment variables by name.

## Prerequisites

A Fly.io API token that can read the organization you want to scan.

> Create a read-only org token with `fly tokens create readonly --org ORG_SLUG`, or an org token with `fly tokens create org --org ORG_SLUG`. A personal access token from `fly auth token` also works.

## Authentication

Arguments:

- `--token` - the Fly.io API token. If you omit it, the provider reads `FLY_API_TOKEN` (or `FLY_ACCESS_TOKEN`).
- `--org` - the slug of the organization to scan. If you omit it, the provider reads `FLY_ORG`, and falls back to your `personal` organization.

```shell
mql shell flyio --token "$(fly tokens create readonly --org acme)" --org acme
```

```shell
export FLY_API_TOKEN=...
mql shell flyio --org acme
```

## Usage

Open an interactive shell:

```shell
mql shell flyio --org acme
```

Scan the organization:

```shell
cnspec scan flyio --org acme
```

## Examples

**Organization members and their roles**

```shell
mql> flyio.organization.members { email role joinedAt twoFactorEnabled }
```

**Apps and their status**

```shell
mql> flyio.apps { name status network }
```

**TLS certificates that expire in the next 30 days**

```shell
mql> flyio.apps { certificates.where(expiresAt < time.now + 30 * time.day) { hostname expiresAt } }
```

**Unencrypted volumes**

```shell
mql> flyio.apps { volumes.where(encrypted == false) { name region sizeGb } }
```

**Machines that expose a port other than 80 or 443**

```shell
mql> flyio.apps { machines.where(publicPorts.any(_ != 80 && _ != 443)) { name region publicPortRanges } }
```

**Public IP addresses**

```shell
mql> flyio.apps { ipAddresses.where(isPublic) { address type region } }
```

**Apps reachable from the internet, including through the shared IPv4 address**

```shell
mql> flyio.apps.where(isPublic) { name sharedIpAddress }
```

**Active deploy and org tokens and who created them**

```shell
mql> flyio.organization.tokens.where(revokedAt == null) { name profile expiresAt createdBy.email app.name }
```

**Tokens each member created**

```shell
mql> flyio.organization.members { email tokens { name profile expiresAt revokedAt } }
```

## Resources

| mql resource | Fly.io object | Source |
|---|---|---|
| `flyio.organization` | Organization | GraphQL `organization` |
| `flyio.organization.member` | Organization membership | GraphQL `organization.members` |
| `flyio.token` | Limited-access token (deploy, org) | GraphQL `limitedAccessTokens` |
| `flyio.wireGuardPeer` | WireGuard peer | GraphQL `organization.wireGuardPeers` |
| `flyio.app` | App | `GET /v1/apps` |
| `flyio.machine` | Machine | `GET /v1/apps/{app}/machines` |
| `flyio.volume` | Volume | `GET /v1/apps/{app}/volumes` |
| `flyio.ipAddress` | IP address | GraphQL `app.ipAddresses` |
| `flyio.certificate` | TLS certificate | GraphQL `app.certificates` |
| `flyio.app.secret` | App secret (name and digest) | `GET /v1/apps/{app}/secrets` |

## Verification

```shell
mql run flyio --org acme -c "flyio.organization { slug type viewerRole }"
```

The provider reads the organization when it connects, and keys the asset on the organization's id, so a wrong slug or a token that cannot read the organization fails the connection.

## Troubleshooting

- `fly.io organization "x" not found`: the token is scoped to another organization. Pass the right `--org`.
- A field that reads `Forbidden`: the token's scope does not cover that data. Fly answers such a GraphQL query with "Not authorized", which the provider reports as `Forbidden`. A deploy token, for example, cannot read the organization's members.
