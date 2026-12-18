# PlanetScale Provider

The `planetscale` provider queries the security posture and configuration of a
PlanetScale organization through the PlanetScale API: single sign-on, members
and their two-factor status, databases and their deploy and branching settings,
branches, the credentials issued for them, service tokens, backup policies,
deploy requests and the recent audit log.

It reads metadata only. Password values, role passwords and service token
values are never read: the provider's API types have no field for them.

## Authentication

The provider authenticates with a PlanetScale service token.

Arguments:

- `--organization` - the organization to scan. Optional when the token has
  access to a single organization, or when `PLANETSCALE_ORG` is set.
- `--token-id` - the service token ID.
- `--token` - the service token.

```shell
mql shell planetscale --organization acme --token-id TOKEN_ID --token TOKEN
```

Without the token flags, the provider reads `PLANETSCALE_SERVICE_TOKEN_ID` and
`PLANETSCALE_SERVICE_TOKEN`:

```shell
export PLANETSCALE_SERVICE_TOKEN_ID=...
export PLANETSCALE_SERVICE_TOKEN=...
mql shell planetscale --organization acme
```

> Create a service token in the PlanetScale app under **Settings > Service
> tokens**, and grant it read accesses only. The provider uses these:
>
> | Access | Reads |
> |---|---|
> | `read_organization` | the organization and its members |
> | `read_database` | databases and PostgreSQL IP restrictions |
> | `read_branch` | branches |
> | `connect_branch`, `connect_production_branch` | password and role metadata (the API gates the listing on these) |
> | `read_backups` | backup policies |
> | `read_deploy_request` | deploy requests |
> | `read_service_tokens` | service tokens and their accesses |
> | `read_audit_logs` | the audit log |
>
> A missing access makes the fields it covers report a "forbidden" error,
> never an empty answer.

## Usage

```shell
mql shell planetscale --organization acme
```

## Examples

**Single sign-on is enforced**

```shell
mql> planetscale.organization.ssoEnabled
```

**Every administrator has two-factor authentication**

```shell
mql> planetscale.organization.members.where(role == "admin").all(twoFactorEnabled)
```

**Production branches have safe migrations enabled**

```shell
mql> planetscale.organization.databases.all(branches.where(production).all(safeMigrations))
```

**No admin password lives forever**

```shell
mql> planetscale.organization.databases.all(branches.all(passwords.where(role == "admin").all(expiresAt != empty)))
```

**Every database backs up its production branches**

```shell
mql> planetscale.organization.databases.all(backupPolicies.any(target == "production"))
```

**Deploying schema changes needs an approval**

```shell
mql> planetscale.organization.databases.all(requireApprovalForDeploy)
```

**Service tokens expire and are limited to known addresses**

```shell
mql> planetscale.organization.serviceTokens { displayName expiresAt cidrs lastUsedAt createdByName accesses { permission resourceName } }
```

## Resources

The resource reference is generated from `resources/planetscale.lr`. The root
is `planetscale.organization`. Credentials depend on the database engine:
MySQL (Vitess) branches issue `passwords`, PostgreSQL branches issue `roles`,
and PostgreSQL databases carry `ipRestrictions`.

`auditLog` reads the entries of the last 7 days, newest first, at most 1000.
`deployRequests` reads the open deploy requests and those deployed in the
last 90 days, not a database's full history.

## Verification

```shell
mql run planetscale --organization acme -c "planetscale.organization { name plan databaseCount }"
```

A "forbidden" error on a field means the service token lacks the access listed
above for it.
