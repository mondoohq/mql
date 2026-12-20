# 1Password Provider

The `onepassword` provider queries the access posture of a 1Password Business or
Enterprise account: vaults and item metadata, users, groups, sign-in attempts
and item usage. It never reads item fields, field values, files or any other
secret: items come from the Connect item overview, which carries no fields.

## Prerequisites

Each part of the account is served by its own 1Password API, with its own
credential. Configure one or more of them; a resource whose API is not
configured returns an error that names the missing flags.

| Data | API | Credential |
|---|---|---|
| `vaults`, `items` | [1Password Connect](https://www.1password.dev/connect/api-reference) | Connect server URL and access token. Connect only sees the vaults its token was granted. |
| `users` | [Users API](https://www.1password.dev/users-api/reference) | OAuth application with the `users.view` scope, plus the account ID. Business and Enterprise only, and not available on accounts that use automated provisioning. |
| `users`, `groups` | Provisioning (SCIM 2.0) | SCIM base URL and bearer token from the provisioning setup. Used for users when the Users API is not configured. |
| `auditEvents`, `signInAttempts`, `itemUsageEvents`, `user.lastSignInAt`, `user.signInAttempts`, `item.usageEvents` | [Events API v3](https://www.1password.dev/events-api/v3/reference/retrieve-audit-events) | OAuth application with the `audit-events.view` scope. Business and Enterprise only. |

## Authentication

| Flag | Environment variable | |
|---|---|---|
| `--connect-host` | `OP_CONNECT_HOST` | URL of the Connect server |
| `--connect-token` | `OP_CONNECT_TOKEN` | Connect access token |
| `--client-id` | `OP_CLIENT_ID` | OAuth application client ID |
| `--client-secret` | `OP_CLIENT_SECRET` | OAuth application client secret |
| `--account` | `OP_ACCOUNT_ID` | Account ID, needed by the Users API |
| `--api-url` | `OP_API_URL` | `https://api.1password.com` (default), `https://api.1password.ca`, `https://api.1password.eu` or `https://api.ent.1password.com` |
| `--scim-url` | `OP_SCIM_URL` | SCIM base URL, for example `https://provisioning.1password.com/scim/v2` |
| `--scim-token` | `OP_SCIM_TOKEN` | Provisioning bearer token |
| `--events-days` | | Days of audit events to read, 1 to 120 (default 30) |

```shell
mql shell onepassword \
  --client-id CLIENT_ID --client-secret CLIENT_SECRET --account ACCOUNT_ID \
  --connect-host https://connect.example.com --connect-token CONNECT_TOKEN
```

> Create the OAuth application under **Integrations** on 1Password.com. Its
> scopes are fixed when it is created, so give it both `users.view` and
> `audit-events.view` to use one client for users and events.

The provider reads the events window once per scan and keeps at most
100,000 events. A larger window logs a warning; the event lists then hold the
first 100,000 events the API returns, while `user.lastSignInAt` still covers
the whole window. Lower `--events-days` to read all of it. Rate-limited
requests (429) are retried after the time the API asks for, up to 60 seconds
per request, and 502, 503 and 504 answers are retried twice.

## Examples

Vaults shared with every member of the account:

```shell
mql> onepassword.vaults.where(type == "EVERYONE") { name itemCount }
```

Suspended users:

```shell
mql> onepassword.users.where(suspended) { email }
```

Active users with no successful sign-in during the events window:

```shell
mql> onepassword.users.where(state == "ACTIVE" && lastSignInAt == null) { email createdAt }
```

Sign-ins refused because no second factor was enrolled:

```shell
mql> onepassword.signInAttempts.where(outcomeReason == "no-factor-enrolled") { actor.email createdAt ipAddress }
```

Concealed fields revealed or copied:

```shell
mql> onepassword.itemUsageEvents.where(action == /concealed-field/) { actor.email item.title vault.name createdAt }
```

Users with more than five failed sign-in attempts:

```shell
mql> onepassword.users.where(signInAttempts.where(outcome == "failure").length > 5) { email }
```

Items exported during the events window:

```shell
mql> onepassword.vaults.flat(items).where(usageEvents.any(action == "vault-item.export")) { title vault.name }
```

Archived items still holding credentials for a website:

```shell
mql> onepassword.vaults { items.where(state == "ARCHIVED" && urls != empty) { title } }
```

## What the APIs do not expose

- **Vault permissions.** Which users and groups can access a vault, and with
  which permissions, is not part of Connect, the Users API, provisioning or
  the Events API. Changes to vault access appear as `vault.access.update`
  audit events.
- **Guests and two-factor enrollment.** No API returns a user's type or
  whether they enrolled a second factor. Sign-ins refused with
  `no-factor-enrolled` are the observable signal.
- **Account policies.** Sign-in and unlock policies, firewall rules,
  two-factor enforcement and password policy have no read API. Changes show up
  as audit events, for example `account.firewall-rules.update`.
- **User UUIDs from provisioning.** `user.id` is the 1Password UUID that
  items and audit events name. Provisioning serves its own IDs, so with users
  read from provisioning only `user.id` is null, `user.scimId` carries the
  provisioning ID, and `item.lastEditedBy` resolves only if provisioning
  happens to use the 1Password UUID. Configure the Users API for both.
- **Group vault access.** Provisioning returns groups and members only.
