# Cisco Duo Provider

The `duo` provider queries the security posture of a Cisco Duo account through
the Duo Admin API: account settings, the global and custom policies,
administrators and administrative units, users with their groups, phones,
hardware tokens and WebAuthn credentials, the protected integrations
(applications), and a bounded window of authentication and administrator logs.
It only reads. It never reads an integration's secret key.

## Prerequisites

An Admin API application in the Duo Admin Panel (**Applications > Protect an
Application > Admin API**). Give it these read permissions:

| Permission                     | Used for                                                       |
| ------------------------------ | -------------------------------------------------------------- |
| Grant resource - Read          | users, groups, phones, hardware tokens, WebAuthn, policies     |
| Grant administrators - Read    | administrators, administrative units, admin login methods      |
| Grant applications             | integrations                                                   |
| Grant settings                 | account settings                                               |
| Grant read log                 | authentication and administrator logs                          |

A field whose permission is missing fails with a forbidden error that names
the permission. The other fields still answer.

The Admin API endpoints for administrators are not available to Duo accounts
provisioned through Cisco Security Cloud Control after May 11, 2026.

## Authentication

Arguments:

- `--api-hostname` - the Admin API hostname, for example `api-xxxxxxxx.duosecurity.com`
- `--integration-key` - the Admin API application's integration key
- `--secret-key` - the Admin API application's secret key

```shell
mql shell duo --api-hostname api-xxxxxxxx.duosecurity.com --integration-key DIXXXXXXXXXXXXXXXXXX --secret-key SECRET
```

> The environment variables `DUO_API_HOSTNAME`, `DUO_INTEGRATION_KEY` and
> `DUO_SECRET_KEY` can provide the same values. Every request is HMAC-signed
> (signature v5) with the secret key; the key itself is never sent.

## Usage

```shell
mql shell duo
```

## Examples

**New users must enroll or are denied, never let through without two factors**

```shell
mql> duo.globalPolicy.newUserBehavior
mql> duo.policies.all(newUserBehavior == null || newUserBehavior != "no-mfa")
```

**Users in bypass**

```shell
mql> duo.users.where(status == "bypass") { username email }
mql> duo.groups.where(status == "Bypass") { name members { username } }
```

**Integrations whose policy lets users skip two-factor authentication**

```shell
mql> duo.integrations.where(policy.userAuthBehavior == "bypass") { name type }
```

**Active users who never enrolled**

```shell
mql> duo.users.where(status == "active" && isEnrolled == false) { username createdAt }
```

**Administrators with a phishing-resistant or hardware factor**

```shell
mql> duo.admins { name role webauthnCredentials.length hardwareToken }
mql> duo.adminAllowedAuthMethods { webauthnEnabled hardwareTokenEnabled smsEnabled voiceEnabled }
```

**Administrators who have not logged in for 90 days**

```shell
mql> duo.admins.where(status == "Active" && (lastLoginAt == null || lastLoginAt < time.now - 90 * time.day)) { name email lastLoginAt }
```

**Admin API integrations that can change the account**

```shell
mql> duo.integrations.where(adminApiPermissions.contains(_ == "write_resource" || _ == "admins" || _ == "settings")) { name adminApiPermissions networksForApiAccess }
```

**Phones without encryption or screen lock**

```shell
mql> duo.phones.where(encrypted == false || screenLockEnabled == false || tampered == true) { name platform users { username } }
```

**Administrator actions with the acting administrator's role**

```shell
mql> duo.administratorLogs { createdAt action object admin.role }
```

**Recent denied authentications**

```shell
mql> duo.authenticationLogs.where(result != "success") { createdAt result reason factor user.username integration.name }
```

## Logs

`authenticationLogs` reads the 1000 most recent authentication events of the
last 7 days in one request; when the window holds more, the provider logs a
warning and the oldest events are left out. `administratorLogs` reads the administrator
actions of the last 7 days, paging forward 1000 actions at a time, up to
10000 actions; past that limit the provider logs a warning and the newest
actions are left out. The Admin API allows two log requests per minute, and
the Duo client waits and retries when the limit is hit, so each page after
the first can take up to a minute.
