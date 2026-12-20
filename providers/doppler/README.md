# Doppler Provider

The `doppler` provider queries the access posture of a Doppler workplace:
who can reach which secrets, through which tokens, and where secrets are
synced to. It covers users, groups, workplace and project roles, service
accounts and their API tokens, projects, environments, configs, service tokens,
trusted IP ranges, integrations and syncs, and a bounded window of the activity
log.

The provider never reads secret values. Secrets are listed by name only, through
the Doppler endpoint that returns names without values. Token values are never
read either: the API returns them only when a token is created.

## Authentication

The provider authenticates with a Doppler API token. Use a personal token or a
service account token with read access to the workplace: a service token is
scoped to a single config and cannot list the workplace.

Arguments:

- `--token` - the Doppler API token. If omitted, the provider reads the
  `DOPPLER_TOKEN` environment variable.

```shell
mql shell doppler --token TOKEN
DOPPLER_TOKEN=TOKEN mql shell doppler
```

> Create a service account in the Doppler dashboard under **Team** >
> **Service Accounts**, give it a read-only workplace role (for example
> Viewer), and generate an API token for it.

## Usage

Open an interactive shell:

```shell
mql shell doppler
```

Scan the workplace:

```shell
cnspec scan doppler
```

## Examples

**No service token has write access to a production config**

```shell
mql> doppler.projects.all(configs.where(environment.slug == "prd").all(serviceTokens.none(access == "read/write")))
```

**Every token expires**

```shell
mql> doppler.projects.all(configs.all(serviceTokens.all(expiresAt != null)))
mql> doppler.serviceAccounts.all(apiTokens.all(expiresAt != null))
```

**Every config is locked**

```shell
mql> doppler.projects.all(configs.all(locked == true))
```

**No config is readable from any IP address**

```shell
mql> doppler.projects.all(configs.none(trustedIps.contains("0.0.0.0/0")))
```

**Project members with a role on every environment**

```shell
mql> doppler.projects { members.where(accessAllEnvironments == true) { type slug role.identifier } }
```

**Users who are not in any group, with their direct project access**

```shell
mql> doppler.users.where(groups.length == 0) { email projectMemberships { project.slug role.identifier } }
```

**Activity of a user**

```shell
mql> doppler.activityLogs.where(actorEmail == "alice@example.com") { createdAt text }
```

**Secret names in a config**

```shell
mql> doppler.config(projectSlug: "backend", name: "prd") { secrets { name } }
```

## Resources

The resource reference is generated from the comments in
[`resources/doppler.lr`](resources/doppler.lr).

## Limits

- The Doppler API returns a secret's visibility (masked, unmasked or
  restricted) and its note only together with its value, so neither is modeled.
- The API exposes no workplace security settings (SAML enforcement, two-factor
  requirements) and no last-seen time for workplace users.
- `activityLogs` reads the 100 most recent entries in one request and logs a
  warning when the window is full.
