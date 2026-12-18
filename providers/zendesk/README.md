# Zendesk Provider

Query the security posture of a Zendesk account: sign-in, session, password and
IP restriction policy, single sign-on, team members and their roles, groups,
organizations, OAuth clients and tokens, webhooks, triggers, automations and the
audit log.

## Authentication

The provider authenticates with an email address and API token, or with an
OAuth access token. Use an admin: security settings, single sign-on
configurations and OAuth clients can only be read by admins.

```bash
# email and API token (Admin Center > Apps and integrations > APIs > Zendesk API)
mql shell zendesk --subdomain acme --email admin@acme.example --token <api_token>

# OAuth access token
mql shell zendesk --subdomain acme --oauth-token <access_token>
```

Each flag falls back to an environment variable:

| Flag            | Environment variable  |
| --------------- | --------------------- |
| `--subdomain`   | `ZENDESK_SUBDOMAIN`   |
| `--email`       | `ZENDESK_EMAIL`       |
| `--token`       | `ZENDESK_API_TOKEN`   |
| `--oauth-token` | `ZENDESK_OAUTH_TOKEN` |

`--subdomain` takes `acme`, `acme.zendesk.com` or `https://acme.zendesk.com`.

An OAuth token needs the `read` scope, or these scopes: `security:read`,
`account_settings:read`, `users:read`, `groups:read`, `organizations:read`,
`webhooks:read`, `triggers:read`, `automations:read` and `auditlogs:read`.

Custom roles and the audit log are available on the Enterprise plan. On other
plans the API refuses them, and the fields return an error rather than an empty
list.

## Examples

```coffee
# Team members must use single sign-on and two-factor authentication
zendesk.security.teamMemberAuthentication { ssoRequired twoFactorRequired passwordSecurityPolicy }

# Session and IP restrictions
zendesk.security { teamMemberSessionTimeoutMinutes maximumSessionDurationMinutes ipRestrictionEnabled ipRanges }

# Admins and agents without two-factor authentication
zendesk.teamMembers.where(active && suspended == false && twoFactorEnabled == false) { name email role }

# Agents that have not signed in for 90 days
zendesk.teamMembers.where(lastLoginAt < time.now - 90 * time.day) { name email lastLoginAt }

# Active single sign-on configurations
zendesk.remoteAuthentications.where(active) { name authMode usedByTeamMembers usedByEndUsers }

# Custom roles that can delete tickets or manage roles
zendesk.customRoles.where(ticketDeletion || manageRoles != "none") { name teamMemberCount }

# Webhooks sending to cleartext endpoints or without authentication
zendesk.webhooks.where(active && (urlScheme == "http" || authenticationType == null)) { name urlHost }

# OAuth tokens that never expire
zendesk.oauthTokens.where(expiresAt == null) { client.name user.email scopes }

# Active triggers that notify webhooks
zendesk.triggers.where(active && webhooks.length > 0) { title webhooks { name urlHost } }

# Sign-ins and changes in the audit log (last 30 days)
zendesk.auditLog.where(sourceType == "apitoken") { action actorName createdAt }
```

## Data handling

The provider never reads secret values. It does not decode JWT shared secrets,
OpenID Connect client secrets, OAuth client secrets, OAuth access or refresh
tokens, webhook credentials, webhook custom header values or webhook signing
secrets. Of a webhook endpoint it keeps only the host and the scheme, since the
path or query can carry a credential. It reports metadata instead:
authentication types, header names, scopes and dates.

## Limits

The audit log covers the last 30 days and stops at 10,000 entries, newest
first; a longer log is cut there and a warning is logged. Users and
organizations outside the listed team members are looked up in batches of 100.
Requests answered with 429 wait out `Retry-After` (at most 60 seconds per
request in total), and 502, 503 and 504 are retried twice with backoff.
