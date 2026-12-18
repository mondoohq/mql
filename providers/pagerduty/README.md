# PagerDuty Provider

The `pagerduty` provider queries the configuration and access posture of a
PagerDuty account through the REST API: users and their roles, teams and their
members, services with the escalation policy and integrations behind each,
escalation policies, on-call schedules and their coverage gaps, business
services, event orchestrations, extensions, and webhook subscriptions.

## Authentication

The provider authenticates with a PagerDuty REST API key. A read-only key is
enough; the provider never writes.

Arguments:

- `--token` - the REST API key. Defaults to the `PAGERDUTY_TOKEN` environment variable.
- `--region` - the service region of the account, `us` (default) or `eu`. Defaults to the `PAGERDUTY_REGION` environment variable.

```shell
mql shell pagerduty --token TOKEN
export PAGERDUTY_TOKEN=TOKEN
mql shell pagerduty --region eu
```

> Create a key in PagerDuty under **Integrations > API Access Keys**. Accounts
> hosted in the EU service region (`<subdomain>.eu.pagerduty.com`) must pass
> `--region eu`.

## Usage

```shell
mql shell pagerduty
```

## Examples

**Admins and owners**

```shell
mql> pagerduty.users.where(role == "admin" || role == "owner") { name email role }
```

**Users who can never be paged**

```shell
mql> pagerduty.users.where(contactMethodCount == 0) { name email }
```

**Services whose escalation policy has a single level and never repeats**

```shell
mql> pagerduty.services.where(escalationPolicy.rules.length < 2 && escalationPolicy.numLoops == 0) { name escalationPolicy.name }
```

**On-call schedules with gaps in the next 14 days**

```shell
mql> pagerduty.schedules.where(coverageGaps.length > 0) { name finalScheduleCoveragePercentage coverageGaps }
```

**Services that never auto-resolve or whose acknowledgements never time out**

```shell
mql> pagerduty.services.where(autoResolveTimeoutSeconds == null || acknowledgementTimeoutSeconds == null) { name }
```

**Teams that own services but no on-call schedule**

```shell
mql> pagerduty.teams.where(services.length > 0 && schedules.length == 0) { name services { name } }
```

**Where one user is on call**

```shell
mql> pagerduty.user(id: "PXPGF42") { name schedules { name } escalationPolicies { name } }
```

**Webhooks that do not deliver over HTTPS**

```shell
mql> pagerduty.webhookSubscriptions.where(deliveryUrlScheme != "https") { description deliveryUrlHost }
```

## Resources

The resource reference is generated from `resources/pagerduty.lr`. Values that
route events or authenticate deliveries are never exposed: integration keys,
integration email addresses, event orchestration routing keys, extension
configuration, webhook signing secrets and custom header values, and the path
and query of extension and webhook URLs (only the scheme and host are kept).
