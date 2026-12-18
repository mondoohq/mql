# LaunchDarkly Provider

The `launchdarkly` provider reads the security posture and configuration of a
LaunchDarkly account: who has access and how (members, teams, custom roles,
API access tokens), how changes are controlled in each environment (required
comments, confirmations, approvals, critical environments), feature flag
hygiene, Relay Proxy configurations, webhooks, the IP allowlist and the recent
audit log.

The provider reads metadata only. Secret values (access tokens, SDK keys,
mobile keys, Relay Proxy keys, webhook signing secrets, full webhook URLs)
are never placed in any field.

## Prerequisites

A LaunchDarkly API access token. A personal or service token with the
**Reader** role reads every resource. With the **Admin** role, `accessTokens`
also lists the personal tokens of every member; with any other role, it lists
the service tokens and the scanning member's own personal tokens. The IP
allowlist is a LaunchDarkly beta API that is available only on some plans.

## Authentication

Arguments:

- `--token` - the LaunchDarkly API access token. Defaults to the `LAUNCHDARKLY_ACCESS_TOKEN` environment variable.
- `--api-host` - the LaunchDarkly instance, for the federal (`https://app.launchdarkly.us`) or EU (`https://app.eu.launchdarkly.com`) instance. Defaults to the `LAUNCHDARKLY_API_HOST` environment variable, then `https://app.launchdarkly.com`.

```shell
mql shell launchdarkly --token ACCESS_TOKEN
```

```shell
export LAUNCHDARKLY_ACCESS_TOKEN=ACCESS_TOKEN
mql shell launchdarkly --api-host https://app.eu.launchdarkly.com
```

> Create a token in the LaunchDarkly UI under **Organization settings > Authorization**.

## Usage

Open an interactive shell:

```shell
mql shell launchdarkly
```

## Examples

**Members without multi-factor authentication**

```shell
mql> launchdarkly.members.where(mfaEnabled == false) { email role lastSeenAt }
```

**Critical environments that do not require approvals**

```shell
mql> launchdarkly.projects { key environments.where(critical && approvalRequired != true) { key } }
```

**Admin access tokens not used for 90 days**

```shell
mql> launchdarkly.accessTokens.where(role == "admin" && (lastUsedAt == null || lastUsedAt < time.now - 90 * time.day)) { name serviceToken lastUsedAt }
```

**Webhooks without a signing secret**

```shell
mql> launchdarkly.webhooks.where(signed == false) { name urlHost active }
```

**Custom roles that allow every action**

```shell
mql> launchdarkly.customRoles.where(policyStatements.any(effect == "allow" && actions.contains("*"))) { key name }
```

**Who acts with a custom role**

```shell
mql> launchdarkly.customRole(key: "release-managers") { members { email } teams { key } accessTokens { name } }
```

**Temporary flags that were never archived**

```shell
mql> launchdarkly.projects { featureFlags.where(temporary && !archived) { key createdAt } }
```

## Resources

| mql resource | Terraform resource |
|---|---|
| `launchdarkly` | none (the account) |
| `launchdarkly.member` | `launchdarkly_team_member` |
| `launchdarkly.team` | `launchdarkly_team` |
| `launchdarkly.customRole` | `launchdarkly_custom_role` |
| `launchdarkly.accessToken` | `launchdarkly_access_token` |
| `launchdarkly.project` | `launchdarkly_project` |
| `launchdarkly.environment` (read through `project.environments`) | `launchdarkly_environment` |
| `launchdarkly.featureFlag` (read through `project.featureFlags`) | `launchdarkly_feature_flag` (summary) |
| `launchdarkly.relayProxyConfiguration` | `launchdarkly_relay_proxy_configuration` |
| `launchdarkly.webhook` | `launchdarkly_webhook` |
| `launchdarkly.auditLogEntry` (read through the `auditLog` field) | none (read-only audit log) |
| `launchdarkly.ipAllowlist` (read through the `ipAllowlist` field) | none |

## Verification

```shell
mql> launchdarkly { accountId tokenKind }
```

Members (by `id` or `email`), teams and projects (by `key`), custom roles (by
`id` or `key`), access tokens, webhooks and Relay Proxy configurations (by
`id`) can be selected directly, for example `launchdarkly.project(key: "default")`.

A refused read (the token's role does not allow it) is reported as an error on
that field, never as an empty list, and names the role action it needs where
LaunchDarkly has one (`viewProject`, `viewTeam`, `viewIpAllowlist`). When
LaunchDarkly answers that a feature is not part of the account's plan, as for
the Enterprise-only IP allowlist, the field reports a not-applicable error.

## Limits

- The audit log is read for the last 7 days, at most the 200 newest entries.
  When the window holds more, the scan logs a warning and `auditLog` holds the
  newest 200.
- Requests answered with 429 (rate limited) or a 5xx status are retried up to
  3 times. A 429 waits as long as `Retry-After` or `X-Ratelimit-Reset` asks,
  at most 20 seconds per retry; a request that still fails reports the error
  of its last answer.
- The LaunchDarkly REST API does not expose account-wide SSO enforcement,
  session duration or an account-wide MFA requirement, so they are not
  queryable. Per-member MFA status (`mfa`, `mfaEnabled`, `mfaEnforced`) is.
