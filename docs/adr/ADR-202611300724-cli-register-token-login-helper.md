# ADR-202611300724: A shared cli/register helper for registration-token login

## Status

Proposed. Date: 2026-11-30. Deciders: mql cli owners. Consulted: cnquery and cnspec maintainers.

## Context

Every Mondoo CLI agent can log in to the platform with a **registration token**: it
exchanges the token for a service-account credential through
`AgentManager.RegisterAgent` and writes the standard `mondoo.yml`. The building
blocks already live in mql — `upstream.ExtractTokenClaims`, `upstream.AgentManager`
/ `NewAgentManagerClient`, `upstream.NewServiceAccountRangerPlugin`, and
`cli/config.StoreConfig` — but there is **no shared orchestration** over them, only
the browser-based `cli/oauthlogin.Login` for the OAuth flow.

As a result each agent reimplements the same token-login sequence in its own
`login` command, and the copies have already drifted:

- validate the token locally (expiry, space scope) before any network call — some
  copies do, some don't;
- resolve the endpoint from `--api-endpoint` else the token's claim;
- build the `AgentInfo` with the hostname `PlatformId`
  (`//platformid.api.mondoo.app/hostname/<host>`) so repeated logins from one host
  register one client — and some copies silently discard the hostname error, so a
  failed lookup quietly produces duplicate agents;
- call `RegisterAgent`, **retrying `Aborted`** (a concurrent IAM change losing a
  write race) with backoff — one copy retries, another does not;
- classify `Unauthenticated`/`PermissionDenied` into a "token rejected" message;
- stage the credential into `mondoo.yml`, **dropping** any `auth`/`scope_mrn`/
  `token` an interactive session left (or they shadow the client key and space);
- verify the credential with an authenticated `PingPong`.

This is error-prone orchestration that every agent needs identically. It belongs in
mql next to the OAuth flow, not copied per tool.

## Decision

Add a `go.mondoo.com/mql/cli/register` package — the token-login sibling of
`cli/oauthlogin` — that owns the sequence:

```go
func Register(ctx context.Context, o Options) (*Result, error)
func (r *Result) Verify(ctx context.Context, httpClient ranger.HTTPClient) error
func (r *Result) Store(configPath string) error
```

- `Options` carries the token and the documented defaults (endpoint from the
  token, name from the hostname, `DefaultMaxRetries` Aborted retries, the
  default HTTP client), with `Hostname`/`Backoff` seams for tests.
- `Register` validates the token, resolves the endpoint, registers retrying
  `Aborted`, classifies rejection errors, and returns the issued
  `ServiceAccountCredentials` plus the agent and space MRNs. A failed hostname
  lookup is **logged, not swallowed**.
- `Result.Verify` sends the authenticated `PingPong`.
- `Result.Store` writes `mondoo.yml` via `cli/config.StoreConfig` (private key
  owner-readable only) after dropping the interactive-session keys.

An agent's `login` command then becomes: parse flags → `Register` → `Store` →
`Verify` → print — with the retry, the endpoint resolution, the error
classification, and the hostname-error handling fixed once, here.

## Consequences

- The registration-token flow has one implementation and one place to fix bugs
  (the silently-dropped hostname error and the missing Aborted retry are fixed
  centrally).
- `cli/register` sits beside `cli/oauthlogin`, so "how a client logs in" is two
  cohesive packages rather than one OAuth package plus N copies.
- No proto or wire change; purely additive library code. Consumers migrate
  incrementally — each replaces its hand-rolled `login` body with these calls on
  its own schedule; nothing breaks until they do.
- `Store` mutates the process-global viper (as `cli/config` already does); it is
  meant for a CLI `login` command, called once, not concurrent use.

## Alternatives

- **Leave it per-agent.** Rejected: the copies have already diverged on retry and
  on hostname-error handling; the divergence is the cost.
- **Put it in `cli/config`.** Rejected: `cli/config` is credential *storage*;
  registration is a network flow, so it belongs in its own package, with only the
  final write going through `cli/config`.
- **Extend `cli/oauthlogin`.** Rejected: that package is the browser/device OAuth
  flow (discovery, loopback, PTY echo); a token register shares none of it, so a
  sibling package keeps each cohesive.
- **A higher-level "login" that picks token vs OAuth.** Deferred: a useful future
  facade, but it should compose `cli/register` and `cli/oauthlogin`, which this ADR
  establishes first.

## References

- [ADR index and id conventions](README.md)
