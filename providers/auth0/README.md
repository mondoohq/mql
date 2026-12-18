# Auth0 Provider

<!-- TODO: one to three sentences describing what this provider inventories and why
     someone would query it (the security posture or assets it exposes). -->
The `auth0` provider connects to Auth0 and inventories it through
read-only queries.

## Prerequisites

<!-- TODO (optional): required tooling, versions, network access, or account permissions.
     Delete this section if there are none. -->

## Authentication

The provider authenticates as a machine-to-machine application authorized for the
[Auth0 Management API](https://auth0.com/docs/api/management/v2). See
[Management API access tokens](https://auth0.com/docs/secure/tokens/access-tokens/management-api-access-tokens)
for how to create the application and grant it scopes.

Arguments:

- `--domain` - the tenant domain, for example `your-tenant.us.auth0.com` (or `AUTH0_DOMAIN`).
- `--client-id` - the application's client ID (or `AUTH0_CLIENT_ID`).
- `--client-secret` - the application's client secret (or `AUTH0_CLIENT_SECRET`).

```shell
mql shell auth0 --domain your-tenant.us.auth0.com --client-id CLIENT_ID --client-secret CLIENT_SECRET
```

> Grant the application these read scopes on the Management API: `read:tenant_settings`,
> `read:clients`, `read:connections`, `read:users`, `read:roles`, `read:actions`,
> `read:log_streams`, `read:resource_servers`, `read:client_grants`, `read:organizations`,
> `read:organization_members`, `read:organization_connections`, `read:attack_protection`,
> `read:guardian_factors`, `read:mfa_policies`, `read:rate_limit_policies`, `read:agents`,
> `read:groups`, `read:signing_keys`, `read:workload_identity_issuers`, and
> `read:connection_profiles`. A missing scope fails only the fields that need it.

## Usage

Open an interactive shell:

```shell
mql shell auth0
```

## Discovery

<!-- TODO (optional): only for providers that emit child assets. Describe the asset model and
     the `--discover` targets, with a scan example. Delete this section if the provider emits a
     single asset. -->

## Examples

<!-- TODO: several labeled example queries. Each should have a short prose lead-in, a runnable
     `mql>` query, and its real output. These are what new developers rely on most, so make them
     copy-pasteable and representative of the provider's key resources. -->

**Example query**

Describe what this query returns.

```shell
mql> auth0.<resource>
```

## Resources

<!-- TODO (optional): a short pointer to the resources this provider exposes. Do NOT hand-list
     every field; the resource reference is generated from the `.lr` schema comments. -->

## Verification

<!-- TODO (optional): one or two quick queries that confirm the connection and permissions work,
     plus what an empty result implies (e.g. missing read permission). -->

## Troubleshooting

<!-- TODO (optional): common errors and their fixes. Delete if not needed. -->
