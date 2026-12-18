# Tencent Cloud Provider

The `tencentcloud` provider connects to a Tencent Cloud account and queries its security configuration through read-only API calls. It covers identity and access (Cloud Access Management users and their sign-in protection, access key metadata, groups, roles, policies, the console password policy, and SAML identity providers), compute (CVM instances and custom images), block storage (CBS disks and their encryption), networking (VPCs, subnets, security groups and their rules, network ACLs, elastic IPs, and flow logs), object storage (COS buckets: ACL, bucket policy, versioning, encryption, logging), load balancers (CLB and listeners), Kubernetes (TKE clusters and their API server endpoints), databases (TencentDB for MySQL and PostgreSQL), keys (KMS), audit logging (CloudAudit), and SSL certificates.

## Prerequisites

A CAM identity with read access. The `ReadOnlyAccess` preset policy covers every resource here; per-service read-only preset policies (for example `QcloudCamReadOnlyAccess`, `QcloudCVMReadOnlyAccess`, `QcloudCOSReadOnlyAccess`) work too, and a service the credential cannot read reports a permission error for its fields only. The account identity is read with `cam:GetUserAppId`, and the region list with `cvm:DescribeRegions`.

Regional resources (CVM, CBS, VPC, CLB, TKE, MySQL, PostgreSQL, KMS) are listed in every region in scope. A region the credential may not read, or whose listing fails, is skipped with a warning and the other regions' results are kept. Only when no region answers does the query fail.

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

**Security groups that open SSH to the internet**

```shell
mql> tencentcloud.vpc.securityGroups.where(ingressRules.any(openToInternet && portRanges.any(from <= 22 && to >= 22))) { securityGroupId name region }
```

**Unencrypted disks and the instances they belong to**

```shell
mql> tencentcloud.cbs.disks.where(encrypted == false) { diskId usage region instance.instanceId }
```

**Instances with a public address and their security groups**

```shell
mql> tencentcloud.cvm.instances.where(publicIpAssigned) { instanceId publicIpAddresses securityGroups { securityGroupId } }
```

**VPCs without an enabled flow log**

```shell
mql> tencentcloud.vpc.vpcs.where(flowLogs.none(enabled)) { vpcId name region }
```

**Buckets that are readable by everyone**

```shell
mql> tencentcloud.cos.buckets.where(acl != "private" || policyAllowsPublicAccess) { name region acl }
```

**Kubernetes API servers open to the whole internet**

```shell
mql> tencentcloud.tke.clusters.where(clusterInternetEnabled && publicEndpointAllowedCidrs.length == 0) { clusterId name region }
```

**Databases with an internet address**

```shell
mql> tencentcloud.mysql.instances.where(internetServiceEnabled) { instanceId internetHost sslEnabled }
mql> tencentcloud.postgresql.instances.where(publicAccessEnabled) { instanceId publicAccessHost sslEnabled }
```

**KMS keys without automatic rotation**

```shell
mql> tencentcloud.kms.keys.where(owner == "user" && usage == "ENCRYPT_DECRYPT" && keyRotationEnabled == false) { keyId alias region }
```

**Certificates that expire within 30 days**

```shell
mql> tencentcloud.ssl.certificates.where(notAfter < time.now + 30 * time.day) { certificateId domain notAfter }
```

**CloudAudit tracking sets that record every event**

```shell
mql> tencentcloud.cloudaudit.tracks.where(enabled && logsAllEvents) { name storageType storageName }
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
