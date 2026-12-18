# Tencent Cloud Provider

The `tencentcloud` provider connects to a Tencent Cloud account and queries its security configuration through read-only API calls. It starts with identity and access: Cloud Access Management (CAM) users and their sign-in protection, access key metadata, groups, roles, policies, the console password policy, and SAML identity providers.

## Prerequisites

A CAM identity with read access. The `QcloudCamReadOnlyAccess` preset policy covers every CAM resource. The account identity is read with `cam:GetUserAppId`, and the region list with `cvm:DescribeRegions`.

The provider never reads secret values. Access keys are reported by their SecretId, status, creation time, and last use, never by their SecretKey.

## Authentication

Arguments:

- `--secret-id` - the SecretId of an API key.
- `--secret-key` - the SecretKey of that API key.
- `--security-token` - the token of a temporary credential (optional).
- `--region` - the region used for global services (default `ap-guangzhou`).
- `--regions` - a comma-separated list that restricts the regions scanned (default: all available regions).

Without flags, the provider reads `TENCENTCLOUD_SECRET_ID`, `TENCENTCLOUD_SECRET_KEY`, `TENCENTCLOUD_SECURITY_TOKEN`, and `TENCENTCLOUD_REGION`, and then the shared credentials file (`~/.tencentcloud/credentials`).

```shell
mql shell tencentcloud --secret-id AKID... --secret-key ...
```

```shell
export TENCENTCLOUD_SECRET_ID=AKID...
export TENCENTCLOUD_SECRET_KEY=...
cnspec scan tencentcloud --regions ap-guangzhou,ap-singapore
```

> Create an API key for a dedicated read-only CAM user in the console under **Cloud Access Management > Users > API Keys**.

## Usage

Open an interactive shell:

```shell
mql shell tencentcloud
```

## Examples

**Account identity and regions in scope**

```shell
mql> tencentcloud { ownerUin uin appId regions }
```

**CAM users who can sign in to the console without a second factor**

```shell
mql> tencentcloud.cam.users.where(consoleLoginEnabled && loginMfaEnabled == false) { name lastLoginAt }
```

**Active access keys that were not used in 90 days**

```shell
mql> tencentcloud.cam.users { name accessKeys.where(active && (lastUsedAt == null || lastUsedAt < time.now - 90 * time.day)) { accessKeyId createdAt lastUsedAt } }
```

**Users with policies attached directly instead of through a group**

```shell
mql> tencentcloud.cam.users.where(attachedPolicies.length > 0) { name attachedPolicies { name type } }
```

**Roles that can be assumed and what they may do**

```shell
mql> tencentcloud.cam.roles.where(type == "user") { name document attachedPolicies { name } }
```

**Console password policy**

```shell
mql> tencentcloud.cam.passwordPolicy { minimumLength mustContain maxPasswordAgeDays reusePasswordLimit retryPasswordLimit }
```

## Resources

The resource reference is generated from the `.lr` schema comments in `resources/tencentcloud.lr`.

## Verification

```shell
mql run tencentcloud -c "tencentcloud.ownerUin"
mql run tencentcloud -c "tencentcloud.cam.users.length"
```

An error naming `AuthFailure.UnauthorizedOperation` and a `cam:` permission means the credential lacks that read permission; the rest of the scan continues.
