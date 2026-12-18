# Sentry Provider

The `sentry` provider connects to a Sentry organization on sentry.io, on a regional instance such as de.sentry.io, or on a self-hosted Sentry server, and reads its security posture and configuration through the Sentry web API: two-factor and SSO requirements, membership settings, data scrubbing, members, teams, projects and their inbound filters and client keys, installed integrations, custom integrations, organization auth tokens, and alerts.

The provider reads settings and metadata only. It never reads a client key's secret or DSN, a project's security token, a custom integration's client secret or webhook headers, or an auth token's value.

## Authentication

Create an auth token in Sentry under **Settings > Account > Personal Tokens**, or create an internal integration under **Settings > Custom Integrations** and use its token. Give it read scopes:

- `org:read`
- `member:read`
- `team:read`
- `project:read`
- `alerts:read`

Arguments:

- `[organization]` or `--organization` - the organization slug, as it appears in Sentry URLs.
- `--token` - the auth token.
- `--url` - the Sentry server. Defaults to `https://sentry.io`. Use `https://de.sentry.io` for an organization in the EU region, or the address of a self-hosted server.

```shell
mql shell sentry my-org --token AUTH_TOKEN
mql shell sentry my-org --url https://de.sentry.io --token AUTH_TOKEN
mql shell sentry my-org --url https://sentry.example.com --token AUTH_TOKEN
```

> If you set the `SENTRY_AUTH_TOKEN`, `SENTRY_ORG` and `SENTRY_URL` environment variables, you can omit the token, the organization and the URL.

## Examples

**Organization security settings**

```shell
mql> sentry.organization { twoFactorRequired requireEmailVerification ssoEnabled ssoRequired openMembership allowSharedIssues enhancedPrivacy dataScrubber dataScrubberDefaults scrubIpAddresses }
```

**Members without two-factor authentication**

Pending invites have no account yet, so `twoFactorEnabled` is null for them.

```shell
mql> sentry.organization.members.where(pending == false && twoFactorEnabled == false) { email role teams { slug } }
```

**Projects that accept events from any domain**

```shell
mql> sentry.organization.projects.where(allowedDomains.contains("*")) { slug platform }
```

**Inbound filters and client keys of each project**

```shell
mql> sentry.organization.projects { slug inboundFilters { id active } clientKeys { name active rateLimitCount rateLimitWindowSeconds } }
```

**Integrations and the scopes they hold**

```shell
mql> sentry.organization.integrations { providerKey name scopes }
mql> sentry.organization.customIntegrations { slug status scopes webhookUrlScheme webhookUrlHost }
```

**Alerts**

```shell
mql> sentry.organization.alerts.length
mql> sentry.organization.alerts { name enabled frequencyMinutes triggerConditions actions lastTriggeredAt projects { slug } }
mql> sentry.project(slug: "web").alerts { name enabled }
```

**Look up a single resource**

```shell
mql> sentry.project(slug: "web") { allowedDomains scrapeJavaScript }
mql> sentry.team(slug: "backend") { members { email } memberships { role member { email } } alerts { name } }
mql> sentry.member(email: "jane@example.com") { role twoFactorEnabled lastLoginAt teams { slug } }
```

## Notes

- `authTokens` lists organization auth tokens. Sentry serves that list only to a signed-in session or an OAuth application token with the `org:tokens` scope. A personal (`sntryu_`) or organization (`sntrys_`) auth token can never read it, so the field returns a not-applicable error; any other refused token returns a forbidden error naming `org:tokens`.
- `alerts` reads the organization's alerts from the alerts API (`/organizations/{org}/workflows/`). An alert's `projects` reads the organization's monitors (`/organizations/{org}/detectors/`) once.
- `sentry.member.teams` reads the member list of every team once, since the organization member list does not name the teams.
- Requests that Sentry rate-limits (429) or that fail at its gateway (502, 503, 504) are retried up to three times, waiting out a `Retry-After` of up to 20 seconds.
- A refused read returns an error naming the scope the token lacks, not an empty value.
