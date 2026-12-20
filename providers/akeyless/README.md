# Akeyless Provider

The `akeyless` provider queries the security posture of an Akeyless account:
account settings, auth methods and their access restrictions, roles and their
rules, targets, items (secrets, keys and certificates) and gateways. It reads
metadata only. Secret values, key material, target credentials and auth method
secrets are never read or exposed.

## Prerequisites

An API key auth method (access ID and access key), or a token, whose role can
list the objects to scan:

- `list` on items, targets, roles and auth methods (rule types `item-rule`,
  `target-rule`, `role-rule` and `auth-method-rule` on `/*`)
- reading the account settings needs an account admin

A refused list answers with a `Forbidden` error for that field rather than an
empty list, so a check never passes on data it could not read.

## Authentication

Arguments:

- `--access-id` - the access ID of an API key auth method (`AKEYLESS_ACCESS_ID`)
- `--access-key` - its access key (`AKEYLESS_ACCESS_KEY`)
- `--token` - a token, used instead of an access ID and access key (`AKEYLESS_TOKEN`)
- `--gateway-url` - the API address, `https://api.akeyless.io` by default, or a
  gateway such as `https://gateway.example.com:8081` (`AKEYLESS_GATEWAY_URL`)
- `--access-type` - `access_key` (the default: access ID and access key, or a
  token), `jwt` or `k8s`; see below
- `--identity-token-file` - the file holding the identity token, for `jwt` and `k8s`
- `--k8s-auth-config-name` - the gateway's Kubernetes auth config, for `k8s`

```shell
mql shell akeyless --access-id p-1a2b3c4d5e6f --access-key ACCESS_KEY
AKEYLESS_TOKEN=t-... mql shell akeyless
```

## Workload identity federation

The provider can authenticate with a short-lived token the workload already
holds, so no access key has to be stored. It sends the token to `/auth` and gets
an Akeyless token back. The identity token file is read again on every
authentication, since CI runners and the kubelet replace it. When the Akeyless
token is about to expire, or is refused, the provider authenticates again once.
`--access-key` and `--token` cannot be combined with these access types.

### OIDC token from a CI job (`--access-type jwt`)

Create an [OAuth2.0/JWT auth method](https://docs.akeyless.io/docs/oauth20jwt)
that trusts the issuer's JWKS, and associate it with a role that can list the
objects to scan (see Prerequisites). Restrict the association with sub-claims, or
every job the issuer signs a token for can authenticate. For GitHub Actions
([Akeyless docs](https://docs.akeyless.io/docs/github-actions)):

```shell
akeyless auth-method create oauth2 \
  --name /mondoo/github-actions \
  --jwks-uri https://token.actions.githubusercontent.com/.well-known/jwks \
  --unique-identifier repository \
  --issuer https://token.actions.githubusercontent.com \
  --audience akeyless \
  --force-sub-claims
akeyless assoc-role-am --role-name /mondoo/scanner \
  --am-name /mondoo/github-actions \
  --sub-claims repository=my-org/my-repo
```

The workflow requests an OIDC token with the same audience, writes it to a file
and passes the auth method's access ID:

```yaml
permissions:
  id-token: write
  contents: read

steps:
  - name: Request an OIDC token
    run: |
      curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=akeyless" | jq -r .value > "$RUNNER_TEMP/oidc-token"
  - name: Scan Akeyless
    run: |
      cnspec scan akeyless --access-type jwt \
        --access-id ${{ vars.AKEYLESS_ACCESS_ID }} \
        --identity-token-file "$RUNNER_TEMP/oidc-token"
```

The same works with any OIDC issuer whose tokens the auth method trusts, for
example GitLab CI (`id_tokens`) or a Kubernetes cluster's service account issuer.

### Kubernetes service account (`--access-type k8s`)

The [Kubernetes auth method](https://docs.akeyless.io/docs/auth-with-kubernetes)
is checked by a gateway, so the service account token is sent only to the
gateway. Create the auth method and the gateway's Kubernetes auth config as the
docs describe, then point `--gateway-url` at the gateway's API address. The
provider reads the pod's mounted token from
`/var/run/secrets/kubernetes.io/serviceaccount/token` unless
`--identity-token-file` names another file.

```shell
mql shell akeyless --access-type k8s \
  --access-id p-1a2b3c4d5e6f \
  --k8s-auth-config-name k8s-conf \
  --gateway-url https://gateway.example.com:8081
```

The cloud identity access types (`aws_iam`, `azure_ad`, `gcp`) are not supported
yet.

## Examples

**Auth methods that can authenticate from anywhere**

```shell
mql> akeyless.authMethods.where(boundIps.length == 0) { name type }
```

**Auth methods whose access never expires**

```shell
mql> akeyless.authMethods.where(expiresAt == null) { name type }
```

**Roles that grant access to every item**

```shell
mql> akeyless.roles.where(rules.any(type == "item-rule" && path == "/*" && !isDeny)) { name }
```

**Roles with account administrator access**

```shell
mql> akeyless.roles.where(admin) { name authMethods { name type } }
```

**Role associations without sub-claims**

```shell
mql> akeyless.roles { name authMethodAssociations.where(subClaims.length == 0) { authMethod.name } }
```

**Rotated secrets that do not rotate automatically**

```shell
mql> akeyless.items.where(type == "ROTATED_SECRET" && !autoRotate) { name rotationIntervalDays lastRotatedAt }
```

**Auth methods that can reach a role, and the roles they reach**

```shell
mql> akeyless.authMethods { name roles { name admin } }
```

**Items without delete protection**

```shell
mql> akeyless.items.where(deleteProtection == false) { name type }
```

**Account restrictions**

```shell
mql> akeyless.settings { allowedClientIps jwtTtlMaximumMinutes itemsProtectedByDefault rotationMaxIntervalDays }
```

## Verification

```shell
mql run akeyless -c "akeyless.authMethods.length"
```

An error naming `Forbidden` means the auth method's role cannot list that kind
of object.

## Not covered

- Event forwarders: the API reads an event forwarder by name only and has no
  list call, so the provider cannot enumerate them.
- Personal items are not part of the account inventory.
