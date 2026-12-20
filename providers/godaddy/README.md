# GoDaddy Provider

The `godaddy` provider queries the domains in a GoDaddy account and their security posture: registration status, expiration and auto-renewal, transfer locks, registrar holds, WHOIS privacy, name servers, registry status codes, DNSSEC, forwarding, and the DNS records of GoDaddy-hosted zones. It only reads. The transfer authorization code and the domain contacts are never read.

## Prerequisites

GoDaddy grants production Domains API access only to accounts that meet its access requirements (a minimum number of domains or a qualifying plan). A valid credential on an ineligible account is refused with `403 ACCESS_DENIED` (or `ACCOUNT_NOT_ELIGIBLE`), and the provider reports that as an access-denied error, never as an empty domain list. The OTE test environment is not restricted.

## Authentication

Arguments:

- `--api-key` and `--api-secret`: a GoDaddy developer key and secret (env: `GODADDY_API_KEY`, `GODADDY_API_SECRET`).
- `--token`: a GoDaddy personal access token, used instead of the key and secret (env: `GODADDY_TOKEN`). It needs the `domains.domain:read` scope.
- `--shopper-id`: the account's shopper id, the customer number shown in the GoDaddy account settings (env: `GODADDY_SHOPPER_ID`). GoDaddy has no endpoint that returns the caller's own account, so the shopper details and the customer-scoped fields (`registryStatusCodes`, `dnssecRecords`, `dnssecEnabled`, `forwards`) need it. Without it, those fields return an error that names the missing flag.
- `--ote`: use the OTE test environment (`https://api.ote-godaddy.com`) instead of production (env: `GODADDY_OTE`).

```shell
mql shell godaddy --api-key API_KEY --api-secret API_SECRET --shopper-id SHOPPER_ID
mql shell godaddy --token PERSONAL_ACCESS_TOKEN --shopper-id SHOPPER_ID
mql shell godaddy --ote --api-key OTE_KEY --api-secret OTE_SECRET
```

> Create a key and secret, or a personal access token, at https://developer.godaddy.com. Keys for OTE and production are separate.

## Usage

```shell
mql shell godaddy
```

The scan produces one asset, the account. Its id is the shopper id when one is given, otherwise a fingerprint of the API key or token.

## Examples

**Domains that do not renew automatically**

```shell
mql> godaddy.domains.where(autoRenewEnabled == false) { name expiresAt }
```

**Domains without a registrar transfer lock**

```shell
mql> godaddy.domains.where(status == "ACTIVE" && locked == false) { name }
```

**Domains expiring within 30 days**

```shell
mql> godaddy.domains.where(expiresAt < time.now + 30 * time.day) { name expiresAt autoRenewEnabled }
```

**DNSSEC on every active domain hosted on GoDaddy DNS**

```shell
mql> godaddy.domains.where(status == "ACTIVE" && usesGodaddyDns) { name dnssecEnabled dnssecRecords }
```

**SPF records of every domain**

```shell
mql> godaddy.domains { name records.where(type == "TXT" && data == /^v=spf1/) { data } }
```

**One domain by name**

```shell
mql> godaddy.domain(name: "example.com") { locked autoRenewEnabled expiresAt nameServers }
```

**Forwarding rules**

```shell
mql> godaddy.domains { name forwards { fqdn type url } }
```

## Resources

- `godaddy`: the account, with `shopper` and `domains`
- `godaddy.shopper`: shopper id, customer id, and market of the account
- `godaddy.domain`: one domain and its registration, lock, privacy, DNSSEC, and forwarding settings
- `godaddy.domain.forward`: a forwarding rule of a domain or subdomain
- `godaddy.domain.record`: a DNS record in a GoDaddy-hosted zone

## Verification

```shell
mql> godaddy.domains.length
```

A number, even 0, means the credential works and the account is eligible. An access-denied error means the account is not eligible for the production Domains API, or the token lacks `domains.domain:read`. An unauthenticated error means the key, secret, or token is wrong, expired, or meant for the other environment (OTE or production).

## Troubleshooting

- **`403 ACCESS_DENIED` on every domain field:** the account does not meet GoDaddy's production Domains API access requirements. Check the account's eligibility on the GoDaddy developer portal.
- **`this field needs the account's shopper id`:** pass `--shopper-id` or set `GODADDY_SHOPPER_ID`.
- **`401`:** an OTE key used against production, or the other way round, is refused the same way as a wrong key.
- **`429`:** GoDaddy rate-limits each credential. The provider waits and retries up to twice, honoring `Retry-After`, then reports a too-many-requests error.
