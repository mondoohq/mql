# DigiCert Provider

The `digicert` provider connects to a DigiCert CertCentral account through the
CertCentral Services API and inventories its certificate orders, the
certificates they issued, validated domains, organizations, users and API
keys. It only sends read requests.

## Prerequisites

- A CertCentral account and an API key (**Automation > API Keys** in
  CertCentral). A key restricted to read access is enough.
- The instance the account is on: `us` (`www.digicert.com`, the default) or
  `eu` (`certcentral.digicert.eu`). An account and its keys exist on one
  instance only, and a key of the other instance is rejected as invalid.

## Authentication

Arguments:

- `--api-key` - the CertCentral API key. Defaults to the `DIGICERT_API_KEY`
  environment variable.
- `--region` - the CertCentral instance, `us` or `eu`. Defaults to the
  `DIGICERT_REGION` environment variable, then `us`.

```shell
export DIGICERT_API_KEY=<api_key>
mql shell digicert --region eu
```

## Usage

Open an interactive shell:

```shell
mql shell digicert
```

## Examples

**API keys without a role restriction**

An unrestricted key can do everything its user can, including ordering and
revoking certificates.

```shell
mql> digicert.apiKeys.where(restrictedToRoleId == 0) { name status lastUsedAt user { username } }
```

**Administrators and when they last signed in**

```shell
mql> digicert.users.where(roles.contains("Administrator")) { username status lastLoginAt }
```

**Certificates that expire within 30 days**

```shell
mql> digicert.certificates.where(notAfter - time.now < 30 * time.day) { commonName notAfter order { id status } }
```

**Issued certificates with a key smaller than 3000 bits or a SHA-1 signature**

`keySizeBits` is read from each order, one request per order.

```shell
mql> digicert.orders.where(status == "issued") { certificate { commonName keySizeBits signatureHash issuerName } }
```

**Domains whose validation for OV certificates has run out**

```shell
mql> digicert.domains.where(ovExpiresAt < time.now) { name dcvMethod ovExpiresAt }
```

## Resources

`digicert` is the entry point: `currentAccount`, `currentUser`, `users`,
`apiKeys`, `organizations`, `domains`, `orders` and `certificates`. The fields
of each are described in the resource reference generated from the schema.

`certificates` lists the primary certificate of every order. Duplicates and
earlier reissues of an order are not listed.

## Verification

```shell
mql run digicert --region eu -c "digicert.currentUser { username roles }"
```

This returns the user the API key belongs to. An `unauthenticated` error
means CertCentral does not know the key on that instance: check the key and
`--region`.

## Troubleshooting

- **`access_denied_invalid_key`**: the key is mistyped or revoked, or it
  belongs to the other instance. Set `--region`.
- **`request_limit_exceeded` (429)**: CertCentral limits each key to 1000
  requests per 3 minutes and 100 per 5 seconds. Fields read from the single
  order (`keySizeBits`, `thumbprint`, `serialNumber`, `notBefore`, `issuedAt`,
  `issuerName`, `validationType`, `autoRenewEnabled`, `dcvMethod`,
  `createdBy`, `expiresAt`) cost one request per order.
