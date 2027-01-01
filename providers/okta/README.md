# Okta Provider

Query and assess an Okta organization: users, groups, applications, policies, authenticators, network zones, admin roles and org settings.

## Authentication

The provider needs the organization's domain (for example `dev-123456.okta.com`) and either an API token or the credentials of a service app.

An API token inherits the privileges of the admin who created it. A service app authenticates with a private key JWT and holds only the scopes it was granted, so it can be limited to read-only access.

### CLI flags

```bash
cnspec shell okta --organization dev-123456.okta.com --token <api-token>
cnspec shell okta --organization dev-123456.okta.com \
  --client-id <client-id> --private-key <pem-or-path> --private-key-id <key-id> \
  --scopes okta.users.read,okta.groups.read
```

### Environment variables

The provider reads the variables of the [Okta Terraform provider](https://registry.terraform.io/providers/okta/okta/latest/docs) and of the [Okta Go SDK](https://github.com/okta/okta-sdk-golang#environment-variables), so an existing setup for either works unchanged.

| Value | Terraform provider | Okta SDK |
|---|---|---|
| Organization | `OKTA_ORG_NAME` plus `OKTA_BASE_URL` (default `okta.com`) | `OKTA_CLIENT_ORGURL` (full URL, such as `https://dev-123456.okta.com`) |
| API token | `OKTA_API_TOKEN` | `OKTA_CLIENT_TOKEN` |
| Authorization mode | | `OKTA_CLIENT_AUTHORIZATIONMODE` (`SSWS` or `PrivateKey`) |
| Service app client ID | `OKTA_API_CLIENT_ID` | `OKTA_CLIENT_CLIENTID` |
| Service app private key (PEM or path) | `OKTA_API_PRIVATE_KEY` | `OKTA_CLIENT_PRIVATEKEY` |
| Service app key ID | `OKTA_API_PRIVATE_KEY_ID` | `OKTA_CLIENT_PRIVATEKEYID` |
| Service app scopes (comma separated) | `OKTA_API_SCOPES` | `OKTA_CLIENT_SCOPES` |

`OKTA_TOKEN` still works but is deprecated and will be removed in Mondoo 16. Use `OKTA_API_TOKEN` instead.

### okta.yaml

Without flags or variables, the provider reads `okta.client` from `~/.okta/okta.yaml`, the file the Okta SDKs read:

```yaml
okta:
  client:
    orgUrl: https://dev-123456.okta.com
    authorizationMode: PrivateKey
    clientId: 0oa1234567890abcdef
    privateKeyId: <key-id>
    scopes:
      - okta.users.read
      - okta.groups.read
    privateKey: |
      -----BEGIN PRIVATE KEY-----
      ...
      -----END PRIVATE KEY-----
```

For an API token, set `token` and leave `authorizationMode` unset or `SSWS`. The `Bearer` and `JWT` modes are not supported.

### Precedence

For each value, the first source that has one wins:

1. CLI flag
2. Terraform provider variable
3. Okta SDK variable
4. `OKTA_TOKEN` (deprecated, logs a warning)
5. `~/.okta/okta.yaml`

The file's credentials are used only when no flag or variable supplies a token or private key, so a credential from one source is never combined with a key from another. They are only sent to the file's own `orgUrl`: if `--organization` or a variable names a different org, the provider stops with an error. The file can still supply the organization when the credential comes from a variable.

When both a token and a private key are set, `OKTA_CLIENT_AUTHORIZATIONMODE` (or `authorizationMode` in the file) picks one. Without a mode, the private key is used. A `--token` or `--private-key` flag always decides.
