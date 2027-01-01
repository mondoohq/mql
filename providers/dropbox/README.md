# Dropbox Provider

The `dropbox` provider connects to a Dropbox Business team and inventories its
members, groups, linked devices, linked third-party apps, and team-wide sharing
configuration through read-only queries.

## Authentication

The provider connects through a Dropbox app with **Team** access. Dropbox
issues short-lived access tokens (a few hours) to new apps, so for a scan
that runs unattended, give the provider the app's refresh token and it fetches
and refreshes access tokens itself:

```shell
mql shell dropbox --refresh-token REFRESH_TOKEN --app-key APP_KEY --app-secret APP_SECRET
```

Leave out `--app-secret` when the refresh token was obtained with PKCE. An
access token alone also works, until it expires:

```shell
mql shell dropbox --token TOKEN
```

Each flag has an environment variable: `DROPBOX_TEAM_TOKEN`,
`DROPBOX_REFRESH_TOKEN`, `DROPBOX_APP_KEY`, and `DROPBOX_APP_SECRET`. A flag
takes precedence over its variable, and a refresh token over an access token.

### Create the app

1. In the [Dropbox App Console](https://www.dropbox.com/developers/apps), choose
   **Create app**, select **Scoped access**, and choose **Full Dropbox** or
   **App folder**. The provider reads no files, so either works.
2. On the **Permissions** tab, enable the team scopes below and choose
   **Submit**. Enabling a team scope makes it a team app.
3. On the **Settings** tab, note the **App key** and **App secret**.

| Scope | Used by |
|---|---|
| `team_info.read` | `dropbox.team`, including `sharingAllowlistDomains` and `sharingAllowlistEmails` |
| `members.read` | `dropbox.members`, and the `member` field of a group's members |
| `groups.read` | `dropbox.groups`, including their `members`, and the member `groups` field |
| `sessions.list` | `dropbox.devices`, `dropbox.linkedApps`, and the member `devices` and `linkedApps` fields |

### Get a refresh token

A team admin authorizes the app once with the offline code flow:

1. Open this URL in a browser, signed in as a team admin, and approve the app:

   ```
   https://www.dropbox.com/oauth2/authorize?client_id=APP_KEY&response_type=code&token_access_type=offline
   ```

   Dropbox shows an authorization code.
2. Exchange the code for a refresh token within a few minutes:

   ```shell
   curl https://api.dropboxapi.com/oauth2/token \
     -d code=AUTHORIZATION_CODE \
     -d grant_type=authorization_code \
     -u APP_KEY:APP_SECRET
   ```

   The `refresh_token` in the response does not expire until the admin or the
   team revokes the app. Store it like a password.

`team_info.read` is required: the provider verifies the credentials
with `team/get_info` when it connects. A refused refresh (a revoked grant, a
wrong app key or secret) fails the connection as unauthenticated. The sharing approve list
(`team/sharing_allowlist/list`) needs the same scope, but it is a preview
endpoint in the Dropbox API. When it is not open to the team or its plan, the
two `sharingAllowlist*` fields return a not-applicable error and the other team
fields still answer.

## Examples

Team identity and sharing posture:

```shell
mql> dropbox.team { name externalSharingAllowed publicSharingAllowed }
```

Domains and addresses on the team's sharing approve list:

```shell
mql> dropbox.team { sharingAllowlistDomains sharingAllowlistEmails }
```

Admins on the team:

```shell
mql> dropbox.members.where(role == /team_admin/) { email status }
```

Groups, their owners, and the status of each owner's account:

```shell
mql> dropbox.groups { name members.where(accessType == "owner") { email member { status } } }
```

Suspended members who still belong to a group:

```shell
mql> dropbox.members.where(status == "suspended" && groups != empty) { email suspendedAt groups { name } }
```
