# Akeyless Provider

The `akeyless` provider queries the security posture of an Akeyless account:
account settings, auth methods and their access restrictions, roles and their
rules, targets, items (secrets, keys and certificates) and gateways. It reads
metadata only. Secret values, key material, target credentials and auth method
secrets are never read or exposed.

## Prerequisites

An API key auth method (access ID and access key), or a token, whose role can
list the objects to scan:

- `list` on items, targets, roles and auth methods (rule types `item-rule`,
  `target-rule`, `role-rule` and `auth-method-rule` on `/*`)
- reading the account settings needs an account admin

A refused list answers with a `Forbidden` error for that field rather than an
empty list, so a check never passes on data it could not read.

## Authentication

Arguments:

- `--access-id` - the access ID of an API key auth method (`AKEYLESS_ACCESS_ID`)
- `--access-key` - its access key (`AKEYLESS_ACCESS_KEY`)
- `--token` - a token, used instead of an access ID and access key (`AKEYLESS_TOKEN`)
- `--gateway-url` - the API address, `https://api.akeyless.io` by default, or a
  gateway such as `https://gateway.example.com:8081` (`AKEYLESS_GATEWAY_URL`)

```shell
mql shell akeyless --access-id p-1a2b3c4d5e6f --access-key ACCESS_KEY
AKEYLESS_TOKEN=t-... mql shell akeyless
```

## Examples

**Auth methods that can authenticate from anywhere**

```shell
mql> akeyless.authMethods.where(boundIps.length == 0) { name type }
```

**Auth methods whose access never expires**

```shell
mql> akeyless.authMethods.where(expiresAt == null) { name type }
```

**Roles that grant access to every item**

```shell
mql> akeyless.roles.where(rules.any(type == "item-rule" && path == "/*" && !isDeny)) { name }
```

**Roles with account administrator access**

```shell
mql> akeyless.roles.where(admin) { name authMethods { name type } }
```

**Role associations without sub-claims**

```shell
mql> akeyless.roles { name authMethodAssociations.where(subClaims.length == 0) { authMethod.name } }
```

**Rotated secrets that do not rotate automatically**

```shell
mql> akeyless.items.where(type == "ROTATED_SECRET" && !autoRotate) { name rotationIntervalDays lastRotatedAt }
```

**Auth methods that can reach a role, and the roles they reach**

```shell
mql> akeyless.authMethods { name roles { name admin } }
```

**Items without delete protection**

```shell
mql> akeyless.items.where(deleteProtection == false) { name type }
```

**Account restrictions**

```shell
mql> akeyless.settings { allowedClientIps jwtTtlMaximumMinutes itemsProtectedByDefault rotationMaxIntervalDays }
```

## Verification

```shell
mql run akeyless -c "akeyless.authMethods.length"
```

An error naming `Forbidden` means the auth method's role cannot list that kind
of object.

## Not covered

- Event forwarders: the API reads an event forwarder by name only and has no
  list call, so the provider cannot enumerate them.
- Personal items are not part of the account inventory.
