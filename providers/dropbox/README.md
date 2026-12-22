# Dropbox Provider

The `dropbox` provider connects to a Dropbox Business team and inventories its
members, groups, linked devices, linked third-party apps, and team-wide sharing
configuration through read-only queries.

## Authentication

The provider needs a Dropbox Business team access token, passed with `--token`
or the `DROPBOX_TEAM_TOKEN` environment variable.

```shell
mql shell dropbox --token TOKEN
DROPBOX_TEAM_TOKEN=TOKEN mql shell dropbox
```

> Create a scoped app with **Team** access in the
> [Dropbox App Console](https://www.dropbox.com/developers/apps), enable the
> scopes below on its **Permissions** tab, and generate a token as a team admin.

| Scope | Used by |
|---|---|
| `team_info.read` | `dropbox.team`, including `sharingAllowlistDomains` and `sharingAllowlistEmails` |
| `members.read` | `dropbox.members`, and the `member` field of a group's members |
| `groups.read` | `dropbox.groups`, including their `members`, and the member `groups` field |
| `sessions.list` | `dropbox.devices`, `dropbox.linkedApps`, and the member `devices` and `linkedApps` fields |

`team_info.read` is required: the provider verifies the token with
`team/get_info` when it connects. The sharing approve list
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
