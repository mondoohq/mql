# INWX Provider

The `inwx` provider queries the security posture of an INWX account: two-factor authentication of the account and its sub-accounts, and every domain with its expiration, renewal mode, transfer lock, WHOIS protection, name servers, delegation, DNSSEC status and keys, contact handles, and the DNS records of zones hosted on INWX name servers. It only reads. The transfer authorization code, the service PIN, bank details, and the names, addresses, phone numbers, and email addresses of contacts and accounts are never read.

It talks to the INWX DomRobot JSON-RPC API (`https://api.domrobot.com/jsonrpc/`), documented at https://www.inwx.de/en/help/apidoc.

## Authentication

Arguments:

- `--user` and `--password`: the INWX username and password (env: `INWX_USERNAME`, `INWX_PASSWORD`).
- `--shared-secret`: the shared secret of the authenticator app, for an account with two-factor authentication (env: `INWX_SHARED_SECRET`). This is the base32 key INWX shows when two-factor authentication is set up. The provider computes the TAN from it at login and unlocks the session with `account.unlock`.
- `--ote`: use the INWX OTE test environment (`https://api.ote.domrobot.com/jsonrpc/`) instead of production (env: `INWX_OTE`). OTE has its own accounts.

```shell
mql shell inwx --user USERNAME --password PASSWORD
mql shell inwx --user USERNAME --password PASSWORD --shared-secret SHARED_SECRET
mql shell inwx --ote --user OTE_USERNAME --password OTE_PASSWORD
```

Both secrets travel as vault password credentials, never as connection options. An inventory or a hosted scan sends the login as `password{user: <username>, secret: <password>}` and, for a two-factor account, the shared secret as `password{user: "shared-secret", secret: <shared secret>}`. A `shared-secret` connection option, as written by older versions, is still read when no such credential is present.

> Use a dedicated sub-account for the API where you can. `inwx.subaccounts` only works for the main account.

The provider logs in once per connection and logs out when the scan ends. The TAN changes every 30 seconds; if INWX refuses the unlock of a two-factor account, check that the clock of the scanning machine is correct, and if two scans started within the same 30 seconds, run the second one again.

## Usage

```shell
mql shell inwx
```

The scan produces one asset, the account. Its id is the INWX account id (prefixed with `ote-` on OTE).

## Examples

**Two-factor authentication on the account and every sub-account**

```shell
mql> inwx.account { username twoFactorEnabled twoFactorMethod }
mql> inwx.subaccounts.where(twoFactorEnabled != true) { username }
```

**Domains that do not renew automatically**

```shell
mql> inwx.domains.where(autoRenewEnabled != true) { name renewalMode expiresAt }
```

**Domains without a transfer lock**

```shell
mql> inwx.domains.where(transferLocked != true) { name status }
```

**Domains expiring within 30 days**

```shell
mql> inwx.domains.where(expiresAt < time.now + 30 * time.day) { name expiresAt renewalMode }
```

**DNSSEC on every domain hosted on INWX DNS**

```shell
mql> inwx.domains.where(usesInwxDns) { name dnssecEnabled dnssecStatus dnssecKeys { keyTag algorithm } }
```

**SPF and DMARC records of every zone**

```shell
mql> inwx.dnsZones { domain records.where(type == "TXT" && (content == /v=spf1/ || name == /^_dmarc\./)) { name content } }
```

**Wildcard records**

```shell
mql> inwx.dnsZones { domain records.where(name == /^\*\./) { type name content } }
```
