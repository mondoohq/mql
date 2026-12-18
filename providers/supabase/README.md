# Supabase Provider

Query the security posture of your Supabase organizations and projects: which
tables are published over the Data API without row-level security, which
row-level security policies admit every row or let the anon role write, which
storage buckets are public, how sign-up, password, and multi-factor
authentication are configured, whether the database enforces SSL and accepts
connections from the whole internet, and what the Supabase security advisor
reports.

The provider only reads. Database checks run catalog queries (`pg_class`,
`pg_namespace`, `pg_attribute`, `pg_type`, `pg_policy`, `pg_roles`) through
the Management API's read-only query endpoint, which runs them as the
project's read-only database user. No table rows are read, and no API key
value, JWT secret, or other credential is reported.

## Prerequisites

A Supabase personal access token, created under **Account > Access Tokens** in
the Supabase dashboard, or an OAuth access token issued to a Supabase OAuth app.
An OAuth token needs read scopes for the areas it is used on, including
`database:read` for the advisor and the catalog queries.

## Authentication

Arguments:

- `--token` - the access token.
- `--organization` - optional, restrict the scan to one organization (slug).

```shell
# flag
mql shell supabase --token ACCESS_TOKEN

# environment variable
export SUPABASE_ACCESS_TOKEN=ACCESS_TOKEN
mql shell supabase
```

## Discovery

The connection is a discovery root. It emits a `supabase-organization` asset
per organization and a `supabase-project` asset per project. Choose with
`--discover organizations`, `--discover projects`, or `--discover all` (the
default).

```shell
cnspec scan supabase --token ACCESS_TOKEN --discover projects
```

## Examples

**Tables published over the Data API without row-level security**

```shell
mql> supabase.projects { name tables.where(exposed && rowSecurityEnabled == false) { schema name } }
```

**Policies that let the anon role write**

```shell
mql> supabase.projects { tables { policies.where(roles.containsAny(["anon", "PUBLIC"]) && command != "SELECT") { name command } } }
```

**Public storage buckets**

```shell
mql> supabase.projects { buckets.where(public) { name } }
```

**Security advisor findings**

```shell
mql> supabase.projects { securityLints { name level detail } }
```

**Authentication settings**

```shell
mql> supabase.projects { authConfig { disableSignup mailerAutoconfirm passwordMinLength passwordHibpEnabled } }
```

## Troubleshooting

- A 403 on a project field usually means the token's account cannot manage
  that project, or an OAuth token lacks the scope for that area.
- `tables` and `securityLints` need a running project. A paused project
  answers with an error.
- The Management API rate-limits requests per account. The provider retries a
  rate-limited request a few times before reporting it.
