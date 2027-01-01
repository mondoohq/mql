# Aiven Provider

Query the configuration and security posture of your Aiven organizations, projects and
services: authentication policy, users, groups and permissions, application users and
their tokens, VPCs and peering connections, static IPs, and per-service settings such as
IP filters, public access, termination protection, maintenance, backups, version lifecycle,
service users, integrations, Kafka ACLs and Kafka topics.

The provider only reads. It never reads secret values: passwords, access keys,
certificates, connection URIs, token values and secret service settings are not mapped,
and service lists are requested with `include_secrets=false`.

## Authentication

The provider authenticates with an Aiven API token. Create a personal token in the Aiven
Console under **User information > Tokens**, or a token for an application user under
**Admin > Application users**.

```bash
# flag
mql shell aiven --token <api_token>

# environment variable
export AIVEN_TOKEN=<api_token>
mql shell aiven
```

`--api-url` points the provider at a different API endpoint (default
`https://api.aiven.io`).

## Permissions

Most fields need only read access to the projects being scanned. Some organization
reads need the permissions below. Aiven defines no read permission for user tokens,
application users and domains, so its API reference names the write permission
for those:

| Field | Aiven permission |
|---|---|
| `aiven.organization.users` | `organization:users:read` |
| `aiven.organization.user.tokens` | `organization:users:write` |
| `aiven.organization.userGroups`, `aiven.organization.userGroup.members`, `aiven.organization.user.groups` | `organization:groups:read` |
| `aiven.organization.applicationUsers` and their tokens | `organization:app_users:write` |
| `aiven.organization.domains` | `organization:domains:write` |
| `aiven.organization.permissions`, `aiven.project.permissions`, `aiven.organization.user.permissions` | `project:permissions:read` |
| `aiven.project.events` | `project:audit_logs:read` |

A refused read reports an error naming the permission rather than an empty list.

## Examples

```coffee
# Organizations that do not require two-factor authentication or SSO
aiven.organizations.where(twoFactorRequired == false && samlEnabled == false) { name }

# Organizations that allow personal tokens from any sign-in method
aiven.organizations.where(personalTokensEnabled && personalTokensRequireAllowedAuthMethod == false) { name }

# Services reachable from any address
aiven.projects { services.where(ipFilters.contains("0.0.0.0/0")) { name type cloudName } }

# Production services without termination protection
aiven.projects.where(tags["env"] == "prod") { services.where(terminationProtection == false) { name } }

# Services on a major version Aiven no longer supports
aiven.projects { services.where(versionState == "eol") { name type version versionEndOfLifeAt } }

# Kafka topics with fewer than two in-sync replicas
aiven.projects { services.where(type == "kafka") { kafkaTopics.where(minInsyncReplicas < 2) { name } } }

# Application user tokens that never expire
aiven.organizations { applicationUsers { name tokens.where(expiresAt == null) { description lastUsedAt } } }

# PostgreSQL users still on MD5 password hashing
aiven.projects { services.where(type == "pg") { users.where(passwordEncryptionType == "md5") { username } } }

# Services with automatic maintenance turned off
aiven.projects { services.where(maintenanceWindowEnabled == false) { name maintenanceWindowDow maintenanceWindowTime } }

# Integrations sending data to a project the token cannot read
aiven.projects { services { integrations.where(destinationServiceProjectName != "" && destinationServiceProject == null) { type destinationServiceProjectName } } }

# Super admins and the roles granted to them directly
aiven.organizations { users.where(isSuperAdmin) { email groups { name } permissions { resourceType resourceId permissions } } }

# Kafka users whose access certificate expires within 30 days
aiven.projects { services.where(type == "kafka") { users.where(accessCertNotAfter < time.now + 30 * time.day) { username accessCertNotAfter } } }

# One project, organization or service by its key
aiven.project(name: "my-project") { services { name state } }
aiven.organization(name: "Acme") { twoFactorRequired }
aiven.service(name: "pg-prod") { plan version }
```

## Asset identity

The asset is identified by the token's user, so its platform ID stays the same
when that user joins or leaves an organization. It is named after the
organization when the user belongs to exactly one, and after the user otherwise.

## Resources

The resources follow the Aiven Terraform provider:

| mql resource | Terraform resource |
|---|---|
| `aiven.organization` | `aiven_organization` |
| `aiven.organization.userGroup` (`members`) | `aiven_organization_user_group` (`aiven_organization_user_group_member`) |
| `aiven.organization.user` | `aiven_organization_user` |
| `aiven.organization.permission` | `aiven_organization_permission` |
| `aiven.organization.applicationUser` | `aiven_organization_application_user` |
| `aiven.organization.applicationUser.token` | `aiven_organization_application_user_token` |
| `aiven.project` | `aiven_project` |
| `aiven.billingGroup` | `aiven_billing_group` |
| `aiven.project.vpc` | `aiven_project_vpc` |
| `aiven.project.vpc.peeringConnection` | `aiven_aws_vpc_peering_connection`, `aiven_gcp_vpc_peering_connection`, `aiven_azure_vpc_peering_connection` |
| `aiven.project.staticIp` | `aiven_static_ip` |
| `aiven.service` | `aiven_pg`, `aiven_kafka`, `aiven_mysql`, `aiven_opensearch` and the other service resources |
| `aiven.service.user` | `aiven_pg_user`, `aiven_kafka_user`, `aiven_mysql_user` and the other service user resources |
| `aiven.service.integration` | `aiven_service_integration` |
| `aiven.service.kafkaAcl` | `aiven_kafka_acl` |
| `aiven.service.kafkaNativeAcl` | `aiven_kafka_native_acl` |
| `aiven.service.kafkaTopic` | `aiven_kafka_topic` |
