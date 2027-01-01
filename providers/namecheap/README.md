# Namecheap Provider

The `namecheap` provider queries the domains and SSL certificates in a Namecheap account and their security posture: expiration and auto-renewal, domain and registrar locks, domain privacy (WhoisGuard), name servers, DNS provider and PremiumDNS, DNS host records, email forwarding, inbound transfers, and certificate expiry. It only reads. Domain contacts are never read, and account balances are not queried.

## Prerequisites

Namecheap API access must be enabled for the account (Profile > Tools > Business & Dev Tools > Namecheap API Access), and the IPv4 address the calls come from must be on the API user's whitelist. Namecheap sets its own requirements for enabling API access (for example a minimum number of domains or account balance); see the Namecheap API introduction.

## Authentication

Arguments:

- `--api-user` and `--api-key`: the API user (the account username) and its API key (env: `NAMECHEAP_API_USER`, `NAMECHEAP_API_KEY`).
- `--client-ip`: the IPv4 address of the machine making the calls, as whitelisted for the API user (env: `NAMECHEAP_CLIENT_IP`). Namecheap rejects every call whose `ClientIp` is not whitelisted.
- `--username`: the account the commands run on, which defaults to the API user (env: `NAMECHEAP_USERNAME`).
- `--sandbox`: use the sandbox (`https://api.sandbox.namecheap.com`) instead of production (env: `NAMECHEAP_SANDBOX`). The sandbox has its own accounts and API keys.

```shell
mql shell namecheap --api-user USER --api-key API_KEY --client-ip 203.0.113.7
mql shell namecheap --sandbox --api-user SANDBOX_USER --api-key SANDBOX_KEY --client-ip 203.0.113.7
```

The API key is sent as a query parameter, as the Namecheap API requires. The provider never logs it and strips the request URL from transport errors.

## Usage

```shell
mql shell namecheap
```

The scan produces one asset, the account. Its id is the account username (prefixed with `sandbox-` for the sandbox).

## Examples

**Domains that do not renew automatically**

```shell
mql> namecheap.domains.where(autoRenewEnabled == false) { name expiresAt }
```

**Domains without a registrar lock**

```shell
mql> namecheap.domains.where(expired == false && registrarLockEnabled == false) { name }
```

**Domains expiring within 30 days**

```shell
mql> namecheap.domains.where(expiresAt < time.now + 30 * time.day) { name expiresAt autoRenewEnabled }
```

**Domains without domain privacy**

```shell
mql> namecheap.domains.where(privacyEnabled == false) { name privacyStatus }
```

**SPF records of every domain on Namecheap DNS**

```shell
mql> namecheap.domains.where(usesNamecheapDns) { name records.where(type == "TXT" && address == /^v=spf1/) { address } }
```

**One domain by name**

```shell
mql> namecheap.domain(name: "example.com") { registrarLockEnabled autoRenewEnabled expiresAt nameServers dnsProviderType }
```

**Email forwarding rules**

```shell
mql> namecheap.domains { name emailType emailForwards { mailbox forwardTo } }
```

**SSL certificates expiring within 30 days**

```shell
mql> namecheap.sslCertificates.where(status == "Active" && expiresAt < time.now + 30 * time.day) { hostName type expiresAt }
```

## Resources

- `namecheap`: the account, with `username`, `domains`, `sslCertificates`, and `transfers`
- `namecheap.domain`: one domain and its renewal, lock, privacy, DNS, and email forwarding settings
- `namecheap.domain.record`: a DNS host record in a Namecheap DNS zone
- `namecheap.domain.emailForward`: an email forwarding rule of a domain
- `namecheap.sslCertificate`: an SSL certificate bought through the account
- `namecheap.transfer`: a domain transfer into the account

DNSSEC: the Namecheap API has no command that reads DNSSEC settings, so the provider does not model them.

## Verification

```shell
mql> namecheap.domains.length
```

A number, even 0, means the credentials and the client IP work. An unauthenticated error means the API user or key is wrong, or API access is not enabled. An access-denied error that mentions the whitelist means the `--client-ip` address is not whitelisted.

## Rate limits and cost

Namecheap limits API calls per minute, hour, and day. The provider answers each field with as few calls as possible: the domain list costs one call per 100 domains, and each per-domain field group costs one call per domain (`registrarLockEnabled`; `nameServers`; `status`, `dnsProviderType`, `premiumDnsEnabled`, and `privacyExpiresAt` share one; `records` and `emailType` share one; `emailForwards`). A rate-limited answer (HTTP 405) is retried with a wait of up to a minute, then reported as a too-many-requests error.

## Troubleshooting

- **`Invalid request IP`** (error 1011150): the `--client-ip` address is not whitelisted, or the calls come from a different address (for example behind NAT). Whitelist the public IPv4 address under Namecheap API Access.
- **`API Key is invalid or API access has not been enabled`** (error 1011102): the key is wrong, belongs to the other environment (sandbox or production), or API access is off.
- **`--client-ip ... is not an IPv4 address`**: Namecheap accepts only IPv4 client addresses.
