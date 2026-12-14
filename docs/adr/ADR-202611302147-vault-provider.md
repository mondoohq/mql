# ADR-202611302147: A provider for HashiCorp Vault

## Status

Proposed. Date: 2026-11-30. Deciders: mql provider owners. Consulted: cnspec policy maintainers.

## Context

mql cannot read a Vault server. What exists today:

- `hcp.vault.cluster` lists the clusters of HashiCorp Cloud Platform with version,
  state and endpoint. It does not read what a cluster contains.
- The top-level `vault` package and `providers-sdk/v1/vault` are credential
  stores for mql itself. They fetch one secret for a connection and model nothing.
- `http.get` can call the Vault HTTP API from an asset that reaches the server
  (with request headers since the `requestHeaders` field). That needs a host, a
  token on that host, and a query that walks list and read endpoints by hand.

Vault is a source of cryptographic material and of the rules it is issued under:
a PKI secrets engine holds certificate authorities, issuing roles and every
certificate it has issued. A cryptographic inventory needs those as typed data,
on an asset of their own, without an agent on a host next to Vault.

The lab workaround shows the cost of not having it: a shell helper on a host
calls `pki/certs` and `pki/cert/<serial>` with curl, a policy reads its output
through `command()`, and the data hangs on that host's asset. A scan of the host
over another path overwrites it.

Measured against Vault 2.0.0 (self-managed, file storage, one PKI mount with a
root and an issuing CA, one role, five certificates):

- `sys/health` and `sys/seal-status` answer without a token and carry
  `cluster_id`, `cluster_name`, `version`, `sealed`, `initialized`, the seal
  type and the key share numbers.
- `sys/mounts`, `sys/auth` and `sys/audit` return one object keyed by mount path.
- List endpoints (`?list=true`) answer **404** with `{"errors":[]}` when the list
  is empty, not 200 with an empty list.
- `pki/issuers` returns ids plus `key_info`; `pki/issuer/<id>`, `pki/roles/<name>`
  and `pki/cert/<serial>` return one record each. A certificate record is the PEM
  plus `revocation_time`. Nothing in these endpoints returns a private key.
- A path the token's policy does not cover answers 403 `permission denied`.

## Decision

1. **A new provider `vault`** in `providers/vault`, connector
   `vault <address>`, root resource `vault`, one asset per Vault cluster.
2. **Read-only over the HTTP API with `net/http`.** GET requests only. The
   provider has no code path that writes, renews, revokes, unseals or issues.
3. **Authentication is a Vault token** (`--token`, `VAULT_TOKEN`, or a password
   credential from the inventory). Optional `--namespace` (`VAULT_NAMESPACE`),
   `--ca-cert` (`VAULT_CACERT`) and `--insecure`. Other auth methods (AppRole,
   Kubernetes, JWT) are follow-up work: each ends in a token, so they add a login
   step in front of the same client.
4. **Asset identity is the cluster id** from `sys/health`:
   `//platformid.api.mondoo.app/runtime/vault/cluster/<cluster_id>`. Platform
   `vault`, title "HashiCorp Vault", version from `sys/health`. Two addresses
   of one cluster are one asset. A sealed server reports no cluster id
   (measured on 2.0.0), so it is identified by its address and shows up as an
   asset of its own until it is unsealed.
5. **First resource set:**

   | Resource | Source | Content |
   | --- | --- | --- |
   | `vault` | `sys/health`, `sys/seal-status` | version, enterprise, cluster, sealed, initialized, standby, seal type, key shares and threshold, storage type, replication modes |
   | `vault.secretsEngine` | `sys/mounts` | path, type, description, accessor, lease TTLs, local, seal wrap, plugin version, options |
   | `vault.authMethod` | `sys/auth` | path, type, description, accessor, lease TTLs, token type, local |
   | `vault.auditDevice` | `sys/audit` | path, type, description, local, options |
   | `vault.policy` | `sys/policies/acl` | name, rules |
   | `vault.pki` | `<mount>/config/crl`, `config/urls`, `config/issuers`, `config/auto-tidy` | one PKI secrets engine: CRL and OCSP settings, AIA URLs, tidy settings, default issuer |
   | `vault.pki.issuer` | `<mount>/issuers`, `issuer/<id>` | id, name, key id, default, usage, revocation signature algorithm, revoked, certificate |
   | `vault.pki.role` | `<mount>/roles`, `roles/<name>` | key type and bits, signature bits, TTLs, allowed domains and the flags that widen them, key usage, issuer |
   | `vault.pki.certificate` | `<mount>/certs`, `cert/<serial>` | serial number, revoked, revocation time, certificate, issuer |

6. **Certificates are `network.certificate`.** The provider hands the PEM to the
   shared `certificates` resource, as `k8s.secret.certificates` does. Subject,
   issuer, validity, key algorithm and size, signature algorithm, fingerprints
   and extensions come from the existing resource, so a certificate from Vault
   is queried with the same fields as one from a TLS endpoint or a file.
7. **References are typed.** `vault.pki.role.issuer`, `vault.pki.defaultIssuer`
   and `vault.pki.certificate.issuer` return `vault.pki.issuer`. A certificate
   finds its issuer by matching its authority key id against the subject key id
   of the mount's issuers, so the reference costs no extra request.
8. **A refusal is an error, an absence is a null** (ADR 046). 403 is
   `Forbidden` with the path the token could not read, 401 and an invalid token
   are `Unauthenticated` with asset scope, a sealed or unreachable server is
   `Unavailable`, an unparsable answer is `MalformedData`. A 404 on a list
   endpoint is an empty list, because that is how Vault says "no entries".
9. **Content ships with the provider:** a query pack with the inventory (engines,
   auth methods, audit devices, issuers, roles, certificates) and a policy with
   checks that can be decided from this data (sealed, audit device present,
   issuer and leaf key sizes and signature algorithms, role limits, expiry,
   CRL and OCSP settings). They go to the content repository in their own change.
10. **Maturity `preview`.** The provider was to stay `experimental` until it
    had been verified against a second Vault version and against OpenBao.
    Both were done before the first release, on container test beds with a
    token that carries only the README's policy: Vault 2.2.2, Vault 1.15.6
    and OpenBao 2.7.3. Namespaces, replication and performance standbys of
    Vault Enterprise are not verified yet.

### Implementation

- `providers/vault/connection`: address parsing (https by default, path prefix
  kept), the HTTP client with token and namespace headers, `get` and `list`
  with the 404 rule, error classification, a per-connection cache of the mount
  table. Unit tests against `httptest`.
- `providers/vault/resources`: `vault.lr`, one Go file per area (`vault.go`,
  `mounts.go`, `policies.go`, `pki.go`), decode tests built from the responses
  measured on Vault 2.0.0.
- `providers/vault/provider`: CLI parsing, connect, detect.
- Registration: `Makefile`, `DEVELOPMENT.md`, `providers/defaults.go`,
  `README.md`.

## Security implications

- **Threat model:** the provider holds a Vault token. The risks are that the
  token reaches another host, that it ends up in stored data, and that the
  provider reads or changes more than an inventory needs.
- **Authentication and authorization:** the token is sent only to the configured
  address, in the `X-Vault-Token` header. The client does not follow redirects
  to another host, so a standby that redirects to an address outside the
  configured one gets no token. What the provider may read is decided by the
  token's Vault policy. The README carries a read-only policy with exactly the
  paths the resources use.
- **Data handling:** no resource returns secret values. The provider does not
  read `secret/`, `cubbyhole/`, transit key material, `sys/raw`, or any
  `issue`, `sign` or `generate` endpoint. PKI endpoints return public
  certificates only. `vault.policy.rules` is the policy text, which describes
  access and holds no credentials. The token is not a field of any resource and
  not part of any resource id.
- **Infrastructure and exposure:** GET only. A provider bug cannot change Vault.
  Listing audit devices needs `sudo` on `sys/audit` in Vault; the README says
  so, and without it `vault.auditDevices` is a `Forbidden` error rather than an
  empty list, so a policy cannot read "no audit device" from a missing right.
- **Supply chain:** no new dependency. The HTTP client is `net/http`.
- **Mitigations and residual risk:** `--insecure` disables certificate
  verification and is off by default; `--ca-cert` is the way to trust a private
  CA. A token with a broader policy than the README's lets a custom query read
  whatever `http.get` could read with it. That is the token owner's decision.

## Performance implications

- One request per list and one per item: a PKI mount with N certificates costs
  N+1 requests when a query touches a field that needs the record. The serial
  numbers alone cost one request. Certificates are fetched on first use of
  `certificate`, `revoked` or `issuer`, not when the list is built.
- The mount table, the issuers of a mount and each certificate record are read
  once per connection.
- No measurement on a large mount yet. A mount with 100,000 stored certificates
  needs 100,000 requests for a full inventory. Follow-up: bounded concurrency,
  and for Vault Enterprise the `cert-metadata` and count endpoints.

## Consequences

### Positive

- Vault becomes an asset with typed data. PKI issuers, roles and certificates
  are queryable without a host, a helper script or a token on a server.
- Certificates from Vault, from TLS endpoints and from files share one resource
  type, so one check covers all three.
- The same API is served by OpenBao, which this client should reach unchanged.

### Negative

- A second place named "vault" in mql next to the credential store. The
  connector is used as `mql shell vault <address>` and the credential command
  as `mql vault <subcommand>`, so the command lines do not collide, but the
  word now has two meanings.
- A check that compares what Vault issued with what a host serves needs both
  assets. A policy sees one asset, so that comparison stays outside mql.
- Per-item requests make large PKI mounts slow until concurrency lands.

### Follow-up

- AppRole, Kubernetes and JWT login.
- Transit keys (type, versions, rotation period, exportable), KV mount
  metadata without values, token and lease counts.
- Enterprise: namespaces as discovered assets, replication status, Sentinel
  policies.
- Verification against OpenBao and a platform name for it.

## Alternatives considered

### Keep reading Vault through `http.get` on a host

Works for one list today. Rejected as the answer: it needs an agent next to
Vault and a token on that host, the data lands on the host's asset, every
query re-implements list-then-read, and nothing is typed.

### Extend the `hcp` provider

`hcp` talks to the HashiCorp Cloud control plane with HCP credentials. A
self-managed Vault has neither. The data plane of an HCP Vault cluster is the
same Vault API this provider reads, so `hcp.vault.cluster` can point at it.

### Use `github.com/hashicorp/vault/api`

The root module already has it for the credential store. Rejected for the
provider: it would be a new dependency of a separate provider module, the
provider needs GET and LIST only, and a `net/http` client is tested with
`httptest` without a fake of the SDK.

### Name the provider `hashicorp-vault` or `hashivault`

Avoids the double meaning of "vault". Rejected: the resource root would be
`hashivault.pki.issuer` or need a name that differs from the provider id, and
OpenBao serves the same API under another vendor name.
