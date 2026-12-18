# HashiCorp Vault Provider

The `vault` provider connects to a HashiCorp Vault cluster through its [HTTP API](https://developer.hashicorp.com/vault/api-docs) and inventories it with read-only calls. It exposes the seal and cluster state, secrets engines, auth methods, audit devices and ACL policies, and for every PKI secrets engine its certificate authorities, issuing roles and stored certificates, and for every SSH secrets engine its CA key and signing roles, so you can audit a Vault cluster for a missing audit device, weak or over-permissive PKI roles, and certificates that are weak, revoked or about to expire.

The provider sends GET requests only and returns no secret values. It reads the settings of KV and transit engines, never a secret stored in a KV engine, `cubbyhole/`, transit key material, or any endpoint that issues or signs.

## Prerequisites

A Vault token, or a role of an AppRole, Kubernetes or JWT auth method that the provider logs in with (see [Logging in with an auth method](#logging-in-with-an-auth-method)). What the provider can read is decided by the token's policy. This policy covers every field and nothing else:

```hcl
path "sys/mounts"          { capabilities = ["read"] }
path "sys/auth"            { capabilities = ["read"] }
path "sys/audit"           { capabilities = ["read", "sudo"] }
path "sys/policies/acl"    { capabilities = ["list"] }
path "sys/policies/acl/*"  { capabilities = ["read", "list"] }
path "+/issuers"           { capabilities = ["list"] }
path "+/issuer/*"          { capabilities = ["read"] }
path "+/roles"             { capabilities = ["list"] }
path "+/roles/*"           { capabilities = ["read", "list"] }
path "+/certs"             { capabilities = ["list"] }
path "+/cert/*"            { capabilities = ["read"] }
path "+/key/*"             { capabilities = ["read"] }
path "+/config/crl"        { capabilities = ["read"] }
path "+/config/urls"       { capabilities = ["read"] }
path "+/config/issuers"    { capabilities = ["read"] }
path "+/config/auto-tidy"  { capabilities = ["read"] }
path "+/config/ca"         { capabilities = ["read"] }
path "sys/config/state/sanitized" { capabilities = ["read"] }
path "sys/key-status"      { capabilities = ["read"] }
path "sys/rotate/config"   { capabilities = ["read"] }
path "+/keys"              { capabilities = ["list"] }
path "+/keys/*"            { capabilities = ["read", "list"] }
path "+/config"            { capabilities = ["read"] }
path "auth/+/config"       { capabilities = ["read"] }
path "auth/+/role"         { capabilities = ["list"] }
path "auth/+/role/*"       { capabilities = ["read", "list"] }
path "auth/token/roles"    { capabilities = ["list"] }
path "auth/token/roles/*"  { capabilities = ["read", "list"] }
path "auth/+/certs"        { capabilities = ["list"] }
path "auth/+/certs/*"      { capabilities = ["read", "list"] }
```

`+` matches one path segment, so the engine lines apply to every mount: `+/keys` to transit and PKI engines, `+/config` to KV engines. Replace it with the mount paths to narrow the policy, for example `pki/issuers`.

`sys/policies/acl/*`, `+/roles/*`, `+/keys/*`, `auth/+/role/*`, `auth/+/certs/*` and `auth/token/roles/*` grant `list` as well as `read`. A list request goes to the path with a trailing slash (`pki/roles/`), which the `*` path also matches, and OpenBao lets that path decide: with `read` alone, it refuses to list the roles.

| Reads | Path |
| --- | --- |
| `vault` (version, seal and cluster state) | `sys/health`, `sys/seal-status` (no token needed) |
| `vault.secretsEngines`, `vault.pkiEngines` | `sys/mounts` |
| `vault.authMethods` | `sys/auth` |
| `vault.auditDevices` | `sys/audit` (Vault requires `sudo` here) |
| `vault.policies`, with `paths` parsed from the rules | `sys/policies/acl`, `sys/policies/acl/<name>` |
| `vault.pki` settings | `<mount>/config/crl`, `config/urls`, `config/issuers`, `config/auto-tidy` |
| `vault.pki.issuers` | `<mount>/issuers`, `<mount>/issuer/<id>` |
| `vault.pki.keys`, `vault.pki.issuer.key` | `<mount>/keys`, `<mount>/key/<id>` |
| `vault.pki.roles` | `<mount>/roles`, `<mount>/roles/<name>` |
| `vault.pki.certificates` | `<mount>/certs`, `<mount>/cert/<serial>` |
| `vault.sshEngines` CA key | `<mount>/config/ca` |
| `vault.ssh.roles` | `<mount>/roles`, `<mount>/roles/<name>` |
| `vault.listeners`, `rawStorageEndpoint`, `uiEnabled`, `introspectionEndpoint`, `mlockDisabled`, `logLevel`, lease TTLs | `sys/config/state/sanitized` |
| `vault.encryptionKey*` | `sys/key-status`, `sys/rotate/config` |
| `vault.transitEngines` | `<mount>/keys`, `<mount>/keys/<name>` |
| `vault.kvEngines` (version 2 settings) | `<mount>/config` |
| `vault.authMethod.roles` | `auth/<path>/role`, `auth/<path>/role/<name>`; for the token method `auth/token/roles`, `auth/token/roles/<name>`; for the cert method `auth/<path>/certs`, `auth/<path>/certs/<name>` |
| `vault.authMethod` kubernetes and jwt settings, with their CA certificates | `auth/<path>/config` |

A field the token may not read reports an access-denied error naming the path, never an empty answer. That matters for `vault.auditDevices`: without the right it is an error, so a check cannot mistake a missing right for "no audit device".

```shell
vault policy write mql-read mql-read.hcl
vault token create -orphan -policy=mql-read -ttl=24h
```

## Authentication

Arguments:

- `[address]` - the address of the server, for example `https://vault.example.com:8200`. A bare host gets `https`.
- `--token` - a Vault token.
- `--namespace` - a Vault Enterprise namespace.
- `--ca-cert` - path of a PEM file with the CA that signed the server certificate.
- `--insecure` (`-k`) - skip TLS certificate verification.

```shell
mql shell vault https://vault.example.com:8200 --token TOKEN
```

The environment variables of the Vault CLI can replace the address and the flags:

```shell
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=TOKEN
export VAULT_CACERT=/etc/vault/ca.pem
mql shell vault
```

`VAULT_NAMESPACE` replaces `--namespace`, and `VAULT_SKIP_VERIFY=true` replaces `--insecure`. A flag wins over its variable.

### Logging in with an auth method

Instead of a token, the provider can log in with an auth method and use the token that the login returns. It revokes that token when the scan ends, so no token outlives the scan. Give the role the read-only policy above as its token policy.

- `--auth-method` - `approle`, `kubernetes` or `jwt`. Without it the provider uses `--token`, which cannot be combined with a login.
- `--auth-mount` - the path the auth method is mounted at, if it is not the method's name (`auth/ci-approle` is `--auth-mount ci-approle`).
- `--role-id`, `--secret-id` - the AppRole credentials. A role with `bind_secret_id=false` needs no secret ID.
- `--role` - the role of a Kubernetes or JWT method. A JWT method with a `default_role` needs none.
- `--jwt-file` - a file with the JWT. The Kubernetes method reads the pod's service account token from `/var/run/secrets/kubernetes.io/serviceaccount/token` when it is not given.

```shell
vault write auth/approle/role/mql token_policies=mql-read token_ttl=10m
cnspec scan vault https://vault.example.com:8200 --auth-method approle \
  --role-id "$(vault read -field=role_id auth/approle/role/mql/role-id)" \
  --secret-id "$(vault write -f -field=secret_id auth/approle/role/mql/secret-id)"

# inside a pod whose service account the role binds
cnspec scan vault https://vault.example.com:8200 --auth-method kubernetes --role mql

# a CI job's OIDC token
cnspec scan vault https://vault.example.com:8200 --auth-method jwt --role ci --jwt-file "$JWT_FILE"
```

A refused login fails the connection with the message Vault gave (`invalid role or secret ID`, `service account name not authorized`). The revocation uses `auth/token/revoke-self`, which the `default` policy grants; a token without it, or a batch token, is left to expire at the end of its TTL.

In an inventory file, the AppRole role ID and secret ID are the `user` and `password` of a password credential, and a JWT can be the `password` instead of a file:

```yaml
spec:
  assets:
    - connections:
        - type: vault
          options:
            address: https://vault.example.com:8200
            auth-method: approle
          credentials:
            - type: password
              user: ROLE_ID
              password: SECRET_ID
```

Connect to the active node or to an address that reaches it. A standby node answers with a redirect to the active node. The provider reports that redirect and does not follow it, so the token is never sent to an address you did not configure.

## Usage

```shell
mql shell vault https://vault.example.com:8200 --token TOKEN
cnspec scan vault https://vault.example.com:8200 --token TOKEN
```

Each cluster is one asset, identified by the cluster ID that Vault reports and by the address it was scanned at. A sealed server can still be connected to: `vault.sealed` is true and the fields that need an unsealed server report that it is unavailable. A sealed server reports no cluster ID, so its scan is matched to the cluster's asset by the address alone.

A namespace has its own secrets engines, auth methods and policies, so each namespace is an asset of its own, named after the cluster and the namespace.

## Examples

**Seal and cluster state** (here a server in dev mode: one key share, storage in memory)

```shell
mql> vault { version sealed sealType sealThreshold sealShares storageType }
vault: {
  sealShares: 1
  sealThreshold: 1
  sealType: "shamir"
  sealed: false
  storageType: "inmem"
  version: "2.0.0"
}
```

**Policies other than root that grant `sudo` or a whole-server path**

```shell
mql> vault.policies.where(name != "root") { name paths.where(capabilities.contains("sudo") || path == "*") { path capabilities } }
```

**Is an audit device enabled?**

```shell
mql> vault.auditDevices { path type options }
```

**PKI roles that issue for any name or accept any key**

```shell
mql> vault.pkiEngines { path roles.where(allowAnyName || keyType == "any") { name maxTtlSeconds } }
```

**Certificate authorities and their keys**

```shell
mql> vault.pkiEngines { path issuers { name isDefault certificate { subject.commonName notAfter signingAlgorithm } } }
```

**Stored certificates that are still valid and expire within 30 days**

```shell
mql> vault.pkiEngines { certificates.where(revoked == false && certificate.expiresIn.days < 30) { serialNumber certificate.subject.commonName } }
```

**Revoked certificates with their issuer**

```shell
mql> vault.pkiEngines { certificates.where(revoked) { serialNumber revokedAt issuer.name } }
```

**Listeners that serve plain HTTP or accept TLS below 1.2**

```shell
mql> vault.listeners.where(tlsDisabled || tlsMinVersion == "tls10" || tlsMinVersion == "tls11") { address tlsMinVersion }
```

**Server settings and the rotation of the encryption key**

```shell
mql> vault { rawStorageEndpoint uiEnabled mlockDisabled encryptionKeyInstalledAt encryptionKeyAutoRotate encryptionKeyRotationIntervalSeconds }
```

**Transit keys that may leave the engine**

```shell
mql> vault.transitEngines { path keys.where(exportable || allowPlaintextBackup) { name type } }
```

**Key algorithms of PKI issuers and transit signing keys**

```shell
mql> vault.pkiEngines { path keys { name type parameterSet issuers { name } } issuers { name certificate { signingAlgorithm publicKeyAlgorithm publicKeyBits } } }
mql> vault.transitEngines { path keys.where(supportsSigning) { name type parameterSet versions { version name certificates { subject.commonName notAfter } } } }
```

**Client certificate roles and the CAs they trust**

```shell
mql> vault.authMethods.where(type == "cert") { path roles { name allowedCommonNames trustedCertificates { subject.commonName signingAlgorithm notAfter } } }
```

**KV version 2 engines and how many versions they keep**

```shell
mql> vault.kvEngines.where(version == 2) { path maxVersions casRequired deleteVersionAfterSeconds }
```

**AppRole roles whose secret IDs never expire or work from any network**

```shell
mql> vault.authMethods.where(type == "approle") { path roles.where(secretIdTtlSeconds == 0 || secretIdBoundCidrs.length == 0) { name tokenPolicies } }
```

**Kubernetes roles that accept every service account**

```shell
mql> vault.authMethods.where(type == "kubernetes") { roles.where(boundServiceAccountNames.contains("*")) { name boundServiceAccountNamespaces } }
```

## Verification

Two queries confirm the connection and the token's policy:

```shell
mql> vault { version sealed clusterName }
mql> vault { secretsEngines auditDevices policies pkiEngines { issuers roles } }
```

The first needs no permission and answers as long as the address reaches a Vault server. In the second, a path the token may not read reports `access denied (<path>)` instead of an empty list; add that path to the token's policy.

The provider is verified against Vault 2.2.2, Vault 1.15.6 and OpenBao 2.7.3, with a token that carries only the policy above. Vault Enterprise (namespaces, replication, performance standbys) is not verified.

## Troubleshooting

- **`unavailable: ... 503 Vault is sealed`**: the server is sealed. `vault.sealed` and the seal-status fields still answer; everything else needs an unsealed server.
- **`redirected to ..., connect to the active node`**: the address reached a standby node. Scan the active node or an address that load-balances to it.
- **`unauthenticated`** when connecting: the token is missing, expired or revoked.
- **A scan of a PKI mount is slow**: Vault returns stored certificates one per request. As soon as a query reads `certificate`, `revoked` or `issuer` of one certificate, the provider reads every certificate of that mount, eight requests at a time. The serial numbers alone cost one request per mount. The time grows with the number of stored certificates times the round trip to the server: 2,000 certificates on a local server add about half a second, 100,000 at a 20 ms round trip about four minutes. Vault has no endpoint that returns stored certificates in bulk. Expired certificates stay stored until a tidy removes them, so auto-tidy with `tidy_cert_store` keeps the count down, and roles for short-lived certificates can set `no_store`.
- **A certificate is missing from `vault.pki.certificates`**: it was issued through a role with `no_store`, which leaves nothing in storage.
