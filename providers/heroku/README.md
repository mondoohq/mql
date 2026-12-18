# Heroku Provider

The `heroku` provider connects to the Heroku Platform API and inventories the
security posture and configuration of a Heroku account: two-factor
authentication and SSO for the account, team and enterprise members, apps and
their stacks, certificates, add-ons, dynos and log drains, Private Space
network rules, pipelines and review apps, and OAuth authorizations.

It reads configuration only. Config var values, certificate private keys, log
drain tokens and credentials, OAuth tokens and OAuth client secrets are never
returned.

## Authentication

The provider authenticates with a Heroku API key.

Arguments:

- `--api-key` - the API key. If you set the `HEROKU_API_KEY` environment
  variable, you can omit the flag.

```shell
mql shell heroku --api-key HEROKU_API_KEY
```

```shell
export HEROKU_API_KEY=...
cnspec scan heroku
```

> Create a key with `heroku authorizations:create --description mql`, or copy
> the API key from Account Settings in the Heroku Dashboard. A key from
> `authorizations:create` can be limited with `--scope`: `read` covers most
> resources, `read-protected` is needed for `heroku.app.configVarNames`, and
> `global` for `heroku.oauthAuthorizations` and `heroku.oauthClients`.

## Usage

Open an interactive shell:

```shell
mql shell heroku
```

The asset is the Heroku account that owns the key. What it sees is what that
account can see: its own apps, the apps it collaborates on, and the teams,
enterprise accounts, Private Spaces and pipelines it is a member of.

## Examples

**Account two-factor authentication and SSO**

```shell
mql> heroku.account { email twoFactorEnabled federated lastLoginAt }
```

**Team members without two-factor authentication**

```shell
mql> heroku.teams { name members.where(twoFactorEnabled == false) { email role } }
```

**Apps on deprecated stacks**

```shell
mql> heroku.apps.where(stack.state == "deprecated") { name stack.name }
```

**Custom domains without ACM and their certificate expiry**

```shell
mql> heroku.apps.where(acmEnabled == false) { name sniEndpoints { name certificateIssuer certificateExpiresAt } }
```

**Private Spaces open to the internet**

```shell
mql> heroku.spaces { name shield trustedIpRanges outboundIps }
mql> heroku.spaces.all(trustedIpRanges.none(_ == "0.0.0.0/0"))
```

**Config var names and log drain destinations**

```shell
mql> heroku.apps { name configVarNames drains { urlScheme urlHost } }
```

**Production apps and their pipelines**

```shell
mql> heroku.apps.where(pipelineCoupling.stage == "production") { name pipeline.name maintenanceEnabled }
```

**Teams without SSO**

```shell
mql> heroku.teams.where(ssoEnabled == false) { name type }
```

**Review app settings**

```shell
mql> heroku.pipelines { name reviewAppConfig { automaticReviewApps waitForCi destroyStaleApps staleDays } }
```

**OAuth authorizations with global scope**

```shell
mql> heroku.oauthAuthorizations.where(scopes.contains("global")) { description createdAt client.name }
```

## Resources

The resource reference is generated from the `.lr` schema comments in
`resources/heroku.lr`. The entry points are `heroku.account` and the lists on
`heroku`: `teams`, `enterpriseAccounts`, `apps`, `spaces`, `pipelines`,
`stacks`, `oauthAuthorizations` and `oauthClients`.

## Verification

```shell
mql run heroku -c "heroku.account.email"
```

A refused call surfaces as an error on the field, never as an empty result: a
`401` means the key is invalid or revoked, and a `403` names the OAuth scope the
call needed.
