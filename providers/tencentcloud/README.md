# Tencent Cloud Provider

The `tencentcloud` provider connects to a Tencent Cloud account and queries its security configuration through read-only API calls. It covers identity and access (Cloud Access Management users and their sign-in protection, access key metadata, groups, roles and the identity providers their trust policies name, policies, the console password policy, SAML and OIDC identity providers for role-based single sign-on, and the SAML and OIDC single sign-on settings for users), compute (CVM instances, custom images, and SSH key pairs), block storage (CBS disks and their encryption, snapshots and the accounts they are shared with, and scheduled snapshot policies), networking (VPCs, subnets, security groups and their rules, network ACLs, elastic IPs, flow logs, route tables and their routes, NAT gateways, VPC peering connections, and VPN gateways), object storage (COS buckets: ACL, bucket policy with its statements, whether it grants access to every caller and which other accounts it names, versioning, encryption, logging, CORS, static website hosting, hotlink protection, replication, lifecycle rules), load balancers (CLB, listeners with their TLS settings, forwarding rules and redirects, and the backends bound to them), Kubernetes (TKE clusters, their API server endpoints, node pools, and worker nodes), databases (TencentDB for MySQL and PostgreSQL, their database accounts, and MySQL database auditing), keys (KMS), audit logging (CloudAudit), and SSL certificates.

## Prerequisites

A CAM identity with read access. The `ReadOnlyAccess` preset policy covers every resource here; per-service read-only preset policies (for example `QcloudCamReadOnlyAccess`, `QcloudCVMReadOnlyAccess`, `QcloudCOSReadOnlyAccess`) work too, and a service the credential cannot read reports a permission error for its fields only. The account identity is read with `cam:GetUserAppId`, and the region list with `cvm:DescribeRegions`. The bucket policy fields read with `cos:GetBucketPolicy`. The identity provider and single sign-on fields read with `cam:GetSAMLProvider`, `cam:DescribeOIDCConfig`, `cam:DescribeUserSAMLConfig`, and `cam:DescribeUserOIDCConfig`.

Regional resources (CVM, CBS, VPC, CLB, TKE, MySQL, PostgreSQL, KMS) are listed in every region in scope. A region the credential may not read, or whose listing fails, is skipped with a warning and the other regions' results are kept. Only when no region answers does the query fail.

The provider never reads secret values. Access keys are reported by their SecretId, status, creation time, and last use, never by their SecretKey. For an identity provider it reports whether a signing public key and a SAML metadata document are stored, the entity ID of that document, and the host and scheme of its URLs, never the key, the document, or the rest of a URL.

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

### Workload identity federation

Instead of an API key, the provider can exchange an OIDC token that the workload already holds (GitHub Actions, GitLab CI, a Kubernetes service account) for a temporary credential of a CAM role. It calls the STS `AssumeRoleWithWebIdentity` API ([reference](https://www.tencentcloud.com/document/api/1150/49454)).

Arguments:

- `--oidc-provider-id` - the name of the CAM OIDC identity provider.
- `--role-arn` - the CAM role to assume, for example `qcs::cam::uin/100000000001:roleName/mql-readonly`.
- `--identity-token-file` - the file that holds the OIDC token.

These flags cannot be combined with `--secret-id`, `--secret-key`, or `--security-token`, and with them the `TENCENTCLOUD_SECRET_*` variables are not read. Each flag falls back to the variable that TKE sets in pods with workload identity: `TKE_PROVIDER_ID`, `TKE_ROLE_ARN`, and `TKE_WEB_IDENTITY_TOKEN_FILE`. When no key, no credentials file, and no flag is set, these variables alone are enough.

The credential lasts two hours. The provider renews it five minutes before it expires and reads the token file again each time, so a token that CI or Kubernetes rotates is picked up.

Setup in Tencent Cloud ([Implementing OIDC-Based Role-Based SSO](https://www.tencentcloud.com/document/product/598/47191)):

1. In the CAM console, open **Identity Providers > Role-Based SSO**, create an OIDC identity provider, and enter the issuer URL (for GitHub Actions, `https://token.actions.githubusercontent.com`), the client ID that the token carries as its audience, and the issuer's signing public key from its `jwks_uri`. CAM stores this key, so update the identity provider when the issuer rotates its keys.
2. Create a role with **IdPs** as the role entity, select the OIDC identity provider, and set the conditions `oidc:iss` and `oidc:aud`. Restrict `oidc:sub` to the workload, for example `repo:my-org/my-repo:ref:refs/heads/main`.
3. Attach a read-only policy to the role, for example `ReadOnlyAccess`.

GitHub Actions:

```yaml
permissions:
  id-token: write
steps:
  - name: Get an OIDC token
    run: |
      curl -sS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=mql-tencentcloud" | jq -r .value > "$RUNNER_TEMP/oidc-token"
  - name: Scan
    run: |
      cnspec scan tencentcloud \
        --oidc-provider-id github \
        --role-arn qcs::cam::uin/100000000001:roleName/mql-readonly \
        --identity-token-file "$RUNNER_TEMP/oidc-token"
```

The audience (`mql-tencentcloud` here) must be the client ID of the identity provider. A GitHub token expires after a few minutes, so a scan longer than two hours needs a fresh token in the file before the credential is renewed.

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

**OIDC identity providers that roles trust, and whether their signing key rotates**

```shell
mql> tencentcloud.cam.roles.where(oidcProviders.length > 0) { name oidcProviders { name enabled issuerUrlHost clientIds signingKeyRotationEnabled } }
mql> tencentcloud.cam.oidcProvider(name: "github") { enabled issuerUrlHost issuerUrlScheme signingKeyPresent }
```

**Single sign-on for CAM users**

```shell
mql> tencentcloud.cam.userSamlSso { enabled auxiliaryDomain entityId }
mql> tencentcloud.cam.userOidcSso { enabled issuerUrlHost clientId scopes }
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

**Route tables with a default route, and where it leads**

```shell
mql> tencentcloud.vpc.routeTables.where(routes.any(isDefault && enabled)) { routeTableId subnets { subnetId } routes.where(isDefault) { gatewayType gatewayId } }
```

**Peering connections to another account**

```shell
mql> tencentcloud.vpc.peeringConnections.where(crossAccount) { peeringConnectionId state peerUin peerVpcId peerRegion }
```

**Buckets that are readable by everyone**

```shell
mql> tencentcloud.cos.buckets.where(acl != "private" || policyAllowsPublicAccess) { name region acl }
```

**Bucket policies that grant access to every caller or name another account**

```shell
mql> tencentcloud.cos.buckets.where(hasWildcardPolicy || externalAccountPrincipals.length > 0) { name region externalAccountPrincipals policyStatements }
```

**Kubernetes API servers open to the whole internet**

```shell
mql> tencentcloud.tke.clusters.where(clusterInternetEnabled && publicEndpointAllowedCidrs.length == 0) { clusterId name region }
```

**Kubernetes node pools whose nodes get a public IP address, or no security group**

```shell
mql> tencentcloud.tke.clusters { clusterId nodePools.where(publicIpAssigned || securityGroups.length == 0) { nodePoolId name } }
```

**Databases with an internet address**

```shell
mql> tencentcloud.mysql.instances.where(internetServiceEnabled) { instanceId internetHost sslEnabled }
mql> tencentcloud.postgresql.instances.where(publicAccessEnabled) { instanceId publicAccessHost sslEnabled }
```

**Database accounts that connect from any host, and superuser accounts**

```shell
mql> tencentcloud.mysql.instances { instanceId auditEnabled accounts.where(hostIsWildcard) { user host globalPrivileges } }
mql> tencentcloud.postgresql.instances { instanceId accounts.where(type == "tencentDBSuper") { name state } }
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
