# Twilio Provider

The `twilio` provider reads the security posture of a Twilio account. It covers the account and its subaccounts, API key metadata, phone numbers and their webhooks, TwiML apps, SIP domains with their credential lists and IP access control lists, messaging and Verify services, Public Key Client Validation keys, voice dialing permissions, SMS geo permissions, and SMS pumping protection. All calls are read-only. The provider never reads auth tokens, API key secrets, or SIP passwords, and reports webhook URLs only by host and scheme, since a URL's path, query and user info can carry credentials. Requests that hit a rate limit (`429`) or a transient `502`, `503` or `504` are retried with backoff, honouring `Retry-After`.

## Prerequisites

The credential needs read access to the account:

- The account's auth token or a **Main** API key reads everything.
- A **Standard** API key can't read accounts (`currentAccount`, `subaccounts`) or API keys (`apiKeys`). Twilio answers those calls with `401` (code 20003), the same answer it gives for a wrong secret. Because the key reads the account's other endpoints, the provider reports those fields as `Forbidden`, not `Unauthenticated`. All other fields work.

## Authentication

Arguments:

- `--account-sid` - the account SID (`AC...`) to scan. Falls back to `TWILIO_ACCOUNT_SID`.
- `--auth-token` - the account's auth token. Falls back to `TWILIO_AUTH_TOKEN`.
- `--api-key` - an API key SID (`SK...`), used instead of the auth token. Falls back to `TWILIO_API_KEY`.
- `--api-secret` - the API key's secret. Falls back to `TWILIO_API_SECRET`.

With the auth token:

```shell
mql shell twilio --account-sid ACXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX --auth-token AUTH_TOKEN
```

With an API key:

```shell
mql shell twilio --account-sid ACXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX --api-key SKXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX --api-secret API_SECRET
```

> Create API keys in the Twilio Console under **Account > API keys & tokens**.

## Usage

Open an interactive shell with the credentials taken from the environment:

```shell
export TWILIO_ACCOUNT_SID=AC...
export TWILIO_AUTH_TOKEN=...
mql shell twilio
```

## Examples

**Account and subaccounts**

```shell
mql> twilio.currentAccount { friendlyName status type }
mql> twilio.subaccounts { friendlyName status type createdAt }
```

**Phone numbers whose webhooks are not all HTTPS**

```shell
mql> twilio.phoneNumbers.where(webhooksUseHttps == false) { phoneNumber voiceUrlScheme voiceUrlHost smsUrlScheme smsUrlHost statusCallbackUrlScheme statusCallbackUrlHost }
```

**API keys older than a year**

```shell
mql> twilio.apiKeys.where(createdAt < time.now - 365 * time.day) { friendlyName sid createdAt }
```

**SIP domains without TLS/SRTP and the IP ranges allowed to call them**

```shell
mql> twilio.sipDomains.where(secureMediaRequired == false) { domainName authCallsIpAccessControlLists { friendlyName ipAddresses { ipAddress cidrPrefixLength } } }
```

**Messaging services and Verify services**

```shell
mql> twilio.messagingServices { friendlyName validityPeriodSeconds scanMessageContent webhooksUseHttps phoneNumbers.length }
mql> twilio.verifyServices { friendlyName codeLength lookupEnabled doNotShareWarningEnabled }
```

**One phone number or Verify service by SID**

```shell
mql> twilio.phoneNumber(sid: "PNXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX") { phoneNumber webhooksUseHttps }
mql> twilio.verifyService(sid: "VAXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX") { friendlyName codeLength }
```

**Countries open to high-risk toll-fraud numbers**

```shell
mql> twilio.voiceDialingPermissions.where(highRiskTollFraudNumbersEnabled) { isoCode name }
```

**SMS pumping protection**

```shell
mql> twilio { smsPumpingProtectionMode smsPumpingProtectionDefaultLevel inheritsMessagingGeoPermissions }
```

## Resources

The resource reference is generated from the `.lr` schema in `resources/twilio.lr`.

## Verification

`twilio.currentAccount.status` confirms that the credentials work. A `Forbidden` error on `twilio.currentAccount` or `twilio.apiKeys` means the scan uses a Standard API key. Use the auth token or a Main API key instead. An `Unauthenticated` error means Twilio rejected the credentials on every endpoint.
