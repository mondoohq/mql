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
