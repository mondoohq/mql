# Test data

Answers of the Vault HTTP API, captured with curl on 2026-11-30 from a Vault
2.0.0 server in dev mode that was set up for this purpose. Nothing here comes
from a production system. The certificates are public material of throwaway
example CAs; there is no private key and no token in these files.

What the server held:

- Audit device `file/`, auth methods `token/`, `userpass/` and `approle/`
  (default lease TTL 1h, maximum 4h).
- `pki/`: root CA "Example Root CA" (RSA 4096), no roles, maximum lease TTL 87600h.
- `pki_int/`: issuing CA "Example Issuing CA" (EC P-384) signed by the root,
  plus the imported root certificate without a key. CRL expiry 24h with auto
  rebuild and delta CRLs, OCSP expiry 1h, auto tidy every 6h. Roles `web`
  (EC P-256, example.com subdomains, no wildcards, maximum 720h), `anything`
  (any name, any key, maximum 43800h), `ephemeral` (not stored, maximum 24h)
  and `legacy` (any name, RSA 2048, maximum 8760h). Four stored certificates,
  `old.example.com` revoked.
- `pki_empty/`: a PKI mount without CA, roles or certificates.

A file is named after the path it answers: `pki_int-config-crl.json` is
`GET /v1/pki_int/config/crl`, `pki_int-certs.json` is
`GET /v1/pki_int/certs?list=true`. The list files of `pki_empty/` and
`pki-roles.json` are 404 answers, `forbidden.json` and `invalid-token.json`
are 403 answers.

The three `sealed-*.json` files were captured after the same server was
sealed with `vault operator seal`: `sys/health` with the query the provider
sends (200), `sys/seal-status` (200) and `sys/mounts` (503).

The files for the server configuration, the encryption key, transit, KV and
auth roles were captured with curl on 2026-12-01 from a Vault 2.2.2 server
in dev mode (`openbao-sys-config-state-sanitized.json` from OpenBao 2.7.3,
set up the same way):

- `transit/`: keys `app` (aes256-gcm96, defaults) and `signing` (ecdsa-p256,
  exportable, plaintext backup and deletion allowed, rotated every 720h).
  `transit-keys-signing.json` holds the public key of that throwaway key.
- `kv2/`: KV version 2 with 5 versions, check-and-set required, versions
  deleted after 720h. `kv1/` is version 1.
- `approle/`: role `ci` (secret ID TTL 1h, secret ID and token bound to
  10.0.0.0/8, token TTL 20m, maximum 1h, policy default) and role `open`
  (defaults; the server leaves out `secret_id_bound_cidrs`).
- `kubernetes/`: API server https://10.0.0.1:443 with a throwaway CA
  certificate and issuer validation off; role `app` (service account app in
  namespace default, token TTL 1h).
- `jwt/`: JWKS URL and bound issuer of Google; role `gh` (audience vault,
  claim repository=org/repo, user claim sub, token TTL 10m).
- `sys/rotate/config`: automatic rotation every 720h or after 3000000000
  encryptions.

`auth-token-roles*.json` are the roles of the token method, captured with curl
on 2026-12-02 from Vault 2.2.2 in dev mode: `ci` (policy default, orphan),
`ops` (policies admin and default, period 24h) and `deploy` (policies matching
`app-*`, root and `admin-*` disallowed, entity aliases `svc-*`, explicit
maximum TTL 8h, not renewable, no default policy, bound to 10.0.0.0/8). Vault
1.15.6 and OpenBao 2.7.3 answered the same way; a role written on Vault
1.15.6 with the legacy `period` and `explicit_max_ttl` reports them as
`token_period` and `token_explicit_max_ttl`.

`listeners-tls.json` is the `listeners` array of
`sys/config/state/sanitized`, captured the same day from Vault 2.2.2,
Vault 1.15.6 and OpenBao 2.7.3 (identical on all three) started with three
TCP listeners: TLS 1.3 minimum with client certificates disabled written as
the string "true", `tls_disable = "1"`, and `tls_disable = false` with one
cipher suite.

`login-*.json` are answers of the login endpoints of Vault 2.2.2 in dev mode,
captured 2026-12-01 with curl; Vault 1.15.6 and OpenBao 2.7.3 sent the same
status codes and messages. `login-approle.json` is a successful AppRole login,
with its token and accessor replaced. The others are refusals: a wrong secret
ID (400), a missing secret ID (400), a Kubernetes service account the role
does not bind (403, from a k3d cluster), a JWT whose claim the role does not
bind (400), and a login at a path where no auth method is mounted (403).

`policy-*.json` are answers of `sys/policies/acl/<name>` from Vault 2.2.2 in
dev mode, captured 2026-12-02 with curl, for policies written in HCL with
parameters and wrapping TTLs (`broad`), in the legacy `policy = "..."` form
(`legacy`), in JSON (`json`), and with a wrapping TTL in days (`days`). Vault
1.15.6 and OpenBao 2.7.3 accepted the same four policies, and refused one with
an uppercase capability.

The files for PKI keys, post-quantum PKI roles, transit key versions, the
cert auth method and the CA certificates of auth methods were captured with
curl on 2026-12-09 from a Vault 2.2.2 server in dev mode:

- `pki_pq/`: issuers `mlroot` (ML-DSA-65, key `mlroot`, the default) and
  `ecroot` (EC P-256, key `ecroot`), plus key `spare` (RSA 2048) that no
  issuer uses. Roles `pq` (ml-dsa, parameter set ml-dsa-87), `pqdefault`
  (ml-dsa without a parameter set) and `legacy` (RSA 2048).
  `pki_empty-keys.json` is the 404 answer of an engine without keys.
- `transit_pq/`: keys `aes` (aes256-gcm96), `mac` (hmac, 64 bytes), `rsa`
  (rsa-3072), `ed` (ed25519) and `signer` (ecdsa-p256, rotated once). Version
  2 of `signer` has a certificate chain: its own certificate, signed by
  `ecroot`, and `ecroot`.
- `cert/`: role `web` (trusts `ecroot`, common names a.example.com and
  b.example.com, OCSP on with `mlroot` as OCSP CA, token TTL 1h) and role
  `pq` (trusts `mlroot`).
- `kubernetes_ca/` with `mlroot` as CA, `jwt_ca/` with `ecroot` as JWKS CA,
  and `jwt_pairs/` with two JWKS URLs of which only the first has a CA.

`auth-jwt_new-config.json`, `auth-oidc-config.json` and
`auth-kubernetes_new-config.json` are 404 answers, captured with curl on
2026-12-09 from Vault 2.2.2 in dev mode: the config of a jwt, oidc or
kubernetes method that was enabled but never configured.

`ssh-*.json` are answers of SSH secrets engines, captured with curl on
2026-12-10 from a Vault 2.2.2 server in dev mode:

- `ssh-ed/`: a CA with a generated ssh-ed25519 key, and role `users` (ca,
  user certificates for any user, algorithm signer default, allowed user key
  lengths ed25519 and rsa 3072 or 4096, extensions permit-pty and
  permit-port-forwarding with permit-pty by default, TTL 30m, max TTL 1h).
- `ssh-rsa/`: a CA with a generated 4096-bit ssh-rsa key, role `hosts` (ca,
  host certificates for subdomains of example.com, algorithm signer
  rsa-sha2-512, TTL 720h), role `usha1` (ca, user certificates, algorithm
  signer ssh-rsa) and role `otp` (otp, default user ubuntu, CIDR 10.0.0.0/8).
- `ssh-noca-config-ca.json` is the 400 answer of config/ca on an SSH engine
  without a CA key. Its role list answered 404.
