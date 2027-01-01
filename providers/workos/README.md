# WorkOS Provider

Query the configuration and security posture of a WorkOS environment:
organizations and their domains, SSO connections, Directory Sync directories,
AuthKit users and their MFA factors, organization memberships and roles,
organization API keys, webhook endpoints, and audit log retention.

## Authentication

The provider authenticates with a WorkOS API key (`sk_...`). An API key belongs
to one WorkOS environment (for example Staging or Production), so each scan
covers one environment. Create a key in the WorkOS dashboard under **API Keys**.

Provide the key in one of two ways:

```bash
# flag
mql shell workos --api-key <api_key>

# environment variable
export WORKOS_API_KEY=<api_key>
mql shell workos
```

The provider only reads. It never reads secret values: webhook signing secrets,
API key values, TOTP secrets and directory SCIM endpoints are not requested or
stored. API keys are shown by their masked `obfuscatedValue`.

The asset is identified by a SHA-256 fingerprint of the API key, because the
WorkOS API has no call that names the environment.

## Examples

```coffee
# Organizations that accept profiles outside their own domains
workos.organizations.where(allowProfilesOutsideOrganization) { name }

# Domains that are not verified
workos.organizations { domains.where(verified == false) { domain state } }

# SSO connections that are not active
workos.ssoConnections.where(state != "active") { name type state organization.name }

# Directories that are not syncing
workos.directories.where(linked == false) { name type state }

# One directory or SSO connection by id
workos.directory(id: "directory_01ECAZ4NV9QMV47GW873HDCX74") { name state groups { name members.length } }
workos.ssoConnection(id: "conn_01E4ZCR3C56J083X43JQXF3JK5") { name state }

# AuthKit users without a verified email address or MFA
workos.users.where(emailVerified == false) { email }
workos.users.where(authenticationFactors.length == 0) { email }

# Organization API keys without an expiration date
workos.organizations { apiKeys.where(expiresAt == null) { name obfuscatedValue lastUsedAt } }

# Audit log retention below one year
workos.organizations { auditLogConfiguration.retentionPeriodDays >= 365 }

# Webhook endpoints must use https
workos.webhookEndpoints.all(urlScheme == "https")
```

## Resources

| mql resource | WorkOS API |
|---|---|
| `workos` | the environment the API key belongs to |
| `workos.organization` | `GET /organizations` |
| `workos.organization.domain` | the `domains` of an organization |
| `workos.ssoConnection` | `GET /connections` |
| `workos.directory` | `GET /directories` |
| `workos.directory.user` | `GET /directories/{id}/users` |
| `workos.directory.group` | `GET /directories/{id}/groups` |
| `workos.user` | `GET /user_management/users` |
| `workos.user.authenticationFactor` | `GET /user_management/users/{id}/auth_factors` |
| `workos.organization.membership` | `GET /user_management/organization_memberships` |
| `workos.role` | `GET /authorization/roles`, `GET /authorization/organizations/{id}/roles` |
| `workos.organization.apiKey` | `GET /organizations/{id}/api_keys` |
| `workos.auditLogConfiguration` | `GET /organizations/{id}/audit_log_configuration` |
| `workos.webhookEndpoint` | `GET /webhook_endpoints` |

An API key that lacks access to one of these endpoints returns a classified
error (`Forbidden`) for that field rather than an empty result.

A rate-limited request (429) is retried after the `Retry-After` the API sends,
for at most 60 seconds per request; a 502, 503 or 504 is retried twice with
exponential backoff.
