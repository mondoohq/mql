# Alibaba Cloud Provider

Query an Alibaba Cloud account: compute, networking, storage, managed databases, identity, and the security services.

```bash
cnspec shell alicloud
cnspec scan alicloud --regions cn-hangzhou,ap-southeast-1
```

## Authentication

Credentials are resolved in this order, stopping at the first that works:

1. **CLI flags** — `--access-key-id`, `--access-key-secret`, `--sts-token`
2. **Environment variables** — `ALIBABA_CLOUD_ACCESS_KEY_ID`, `ALIBABA_CLOUD_ACCESS_KEY_SECRET`, `ALIBABA_CLOUD_SECURITY_TOKEN` (the legacy `ALICLOUD_ACCESS_KEY` / `ALICLOUD_SECRET_KEY` names are also accepted)
3. **Workload identity federation** — `--oidc-provider-arn`, `--role-arn`, `--identity-token-file`, or `ALIBABA_CLOUD_OIDC_PROVIDER_ARN`, `ALIBABA_CLOUD_ROLE_ARN`, `ALIBABA_CLOUD_OIDC_TOKEN_FILE` (see below)
4. **Shared credentials file** — `~/.alibabacloud/credentials`
5. **ECS instance RAM role** — when running on an ECS instance with a role attached

### Access key

```bash
cnspec shell alicloud --access-key-id <id> --access-key-secret <secret>
```

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID=<id>
export ALIBABA_CLOUD_ACCESS_KEY_SECRET=<secret>
cnspec shell alicloud
```

### Assuming a RAM role

Scanning a member account from a management account, or using a dedicated audit role:

```bash
cnspec scan alicloud \
  --role-arn acs:ram::<uid>:role/<role-name> \
  --access-key-id <id> --access-key-secret <secret>
```

`--role-session-name` sets the session name (default `mondoo`).

### Temporary credentials

```bash
export ALIBABA_CLOUD_SECURITY_TOKEN=<token>
cnspec shell alicloud --access-key-id <id> --access-key-secret <secret>
```

### Workload identity federation

A workload that already holds an OIDC identity token (GitHub Actions, GitLab CI, a Kubernetes service account) can scan without a long-lived access key. The provider sends the token to STS [AssumeRoleWithOIDC](https://www.alibabacloud.com/help/en/ram/api-assumerolewithoidc) and gets temporary credentials for a RAM role. It reads the token file again before every exchange, so a runner or kubelet that rotates the file just works, and it exchanges again shortly before the STS credentials expire (one hour by default).

Set up Alibaba Cloud once ([OIDC-based SSO overview](https://www.alibabacloud.com/help/en/ram/user-guide/overview-of-oidc-based-sso)):

1. In RAM, [create an OIDC identity provider](https://www.alibabacloud.com/help/en/ram/manage-an-oidc-idp). For GitHub Actions the issuer URL is `https://token.actions.githubusercontent.com`; add the issuer's certificate thumbprint and a client ID, for example `mondoo`. The client ID must match the `aud` claim of the token.
2. [Create a RAM role for the identity provider](https://www.alibabacloud.com/help/en/ram/user-guide/create-a-ram-role-for-a-trusted-idp) and grant it the read permissions listed under [Permissions](#permissions). Limit who can assume it with `oidc:sub` in the trust policy:

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Federated": "acs:ram::<uid>:oidc-provider/github" },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "oidc:iss": ["https://token.actions.githubusercontent.com"],
          "oidc:aud": ["mondoo"],
          "oidc:sub": ["repo:<org>/<repo>:ref:refs/heads/main"]
        }
      }
    }
  ]
}
```

Then point the provider at the identity provider, the role, and the token file:

```bash
cnspec scan alicloud \
  --oidc-provider-arn acs:ram::<uid>:oidc-provider/github \
  --role-arn acs:ram::<uid>:role/<role-name> \
  --identity-token-file /path/to/token
```

`--role-session-name` sets the session name (default `mondoo`). An access key next to `--oidc-provider-arn` or `--identity-token-file` is an error, so it is always clear which identity scanned.

A GitHub Actions job requests a token with the client ID as audience and writes it to a file:

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - name: Get an OIDC token for Alibaba Cloud
        run: |
          curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=mondoo" | jq -r .value > "$RUNNER_TEMP/alicloud-token"
      - name: Scan
        run: |
          cnspec scan alicloud \
            --oidc-provider-arn acs:ram::<uid>:oidc-provider/github \
            --role-arn acs:ram::<uid>:role/<role-name> \
            --identity-token-file "$RUNNER_TEMP/alicloud-token"
```

Without the flags the provider reads the same environment variables as the Alibaba Cloud SDKs: `ALIBABA_CLOUD_OIDC_PROVIDER_ARN`, `ALIBABA_CLOUD_ROLE_ARN`, `ALIBABA_CLOUD_OIDC_TOKEN_FILE` and, optionally, `ALIBABA_CLOUD_ROLE_SESSION_NAME`. On ACK with [RRSA](https://www.alibabacloud.com/help/en/ack/ack-managed-and-ack-dedicated/user-guide/use-rrsa-to-authorize-pods-to-access-different-cloud-services) enabled, the webhook injects these variables into the pod (the token audience, and so the client ID, is `sts.aliyuncs.com`), so `cnspec scan alicloud` needs no flags there. When an access key is also set in the environment, the access key wins, as before. `ALIBABA_CLOUD_STS_ENDPOINT` sets the STS endpoint, and `ALIBABA_CLOUD_STS_REGION` selects a regional one.

A token that STS rejects (expired, wrong issuer or audience, unknown identity provider) is reported as unauthenticated; a role whose trust policy does not allow the token is reported as forbidden.

## Permissions

The credential needs read-only access. The `ReadOnlyAccess` system policy covers everything the provider queries. To scope it more tightly, grant the `Describe*`, `List*`, and `Get*` actions for the services you intend to query.

Some services answer only in the region or partition that owns them. WAF, Cloud Firewall, Anti-DDoS, and Security Center are center services reached through `cn-hangzhou` (China) or `ap-southeast-1` (international); CloudSSO through `cn-shanghai` or `us-east-1`. The provider probes both and reports an error only when neither answers, so a partition that legitimately has no such service reads as empty rather than failing the scan.

RAM, ActionTrail, Resource Management, and Cloud Enterprise Network are global and carry no region in their endpoint at all.

OSS access points (`alicloud.oss.accessPoints`) are listed through the OSS endpoint of every scanned region, and need `oss:ListAccessPoints`, `oss:GetAccessPoint`, and `oss:GetAccessPointPolicy`.

Platform for AI (`alicloud.pai`) runs in a subset of regions. Its resources are read only in the scanned regions that offer PAI, and need the `paiworkspace:List*`, `eas:List*`/`eas:Describe*`, and `paidsw:ListInstances` actions. Model Studio (`alicloud.modelStudio`) is read in cn-beijing, cn-hongkong, ap-southeast-1, us-east-1, and eu-central-1, and needs `modelstudio:ListWorkspaces`, `modelstudio:ListApiKeys`, and `modelstudio:GetTelemetrySettings`.

## Regions

By default every region enabled on the account is scanned. Narrow it with either flag:

```bash
cnspec scan alicloud --regions cn-hangzhou,ap-southeast-1
cnspec scan alicloud --filters regions=cn-hangzhou --filters exclude:regions=cn-beijing
```

`--region` sets only the region used for account resolution and global services; it does not restrict the scan.

## Discovery

Scanning an account discovers one asset per major service object, each scoped to that object:

| Target | Assets |
|---|---|
| `accounts` | the account itself (always the root asset) |
| `k8s-clusters` | ACK clusters |
| `albs` | Application Load Balancers |
| `nlbs` | Network Load Balancers |
| `vpcs` | VPC networks |
| `oss-buckets` | OSS buckets |
| `rds-instances` | RDS instances |
| `slbs` | Classic Load Balancers |
| `redis-instances` | ApsaraDB for Redis instances |
| `mongodb-instances` | ApsaraDB for MongoDB instances |
| `polardb-clusters` | PolarDB clusters |
| `fc-functions` | Function Compute functions |
| `acr-instances` | Container Registry instances |
| `es-clusters` | Elasticsearch clusters |
| `waf` | Web Application Firewall instances |
| `cloud-firewall` | the account's Cloud Firewall, when provisioned |
| `auto` / `all` | every target above |

```bash
cnspec scan alicloud --discover vpcs,albs
cnspec scan alicloud --discover accounts   # the account only, no child assets
```

## Filters

`--filters` narrows what discovery turns into assets. Filters are applied in the resource listers, so a scan and a plain MQL query see the same set.

| Filter | Effect |
|---|---|
| `regions=<csv>` | scan only these regions |
| `exclude:regions=<csv>` | skip these regions |
| `tag:<key>=<value[,value]>` | keep only objects carrying one of these tag values |
| `exclude:tag:<key>=<value[,value]>` | drop objects carrying one of these tag values |

```bash
cnspec scan alicloud --filters tag:Environment=production
cnspec scan alicloud --filters tag:Team=platform,security --filters exclude:tag:Lifecycle=temporary
```

An exclude filter always wins over an include filter. Tag filters apply to the objects that carry tags — ACK clusters, load balancers (ALB, NLB, and CLB), VPCs, ECS instances, OSS buckets, RDS/Redis/MongoDB instances, PolarDB clusters, and Function Compute functions. WAF and Cloud Firewall are untagged account-level services, so tag filters do not narrow them.

Tag lookups that cost a separate API call (OSS buckets, RDS instances) are only performed when a tag filter is actually set.

## Examples

```coffee
# ECS instances with a public address whose metadata service
# hands out role credentials without requiring a token
alicloud.ecs.instances.where(publicNetworkAccess && metadataHttpTokens != "required") {
  instanceName ramRole { roleName }
}

# security groups open to the world
alicloud.ecs.securityGroups {
  securityGroupName
  permissions.where(sourceCidrIp == "0.0.0.0/0") { ipProtocol portRange }
}

# a rule scoped to a prefix list carries no CIDR of its own; the blocks it
# admits live on the list
alicloud.ecs.securityGroups {
  securityGroupName
  permissions { ipProtocol portRange sourcePrefixList { prefixListName cidrBlocks } }
}

# prefix lists that open every rule pointing at them
alicloud.ecs.prefixLists.where(cidrBlocks.contains("0.0.0.0/0")) {
  prefixListName associationCount
}

# what a load balancer with a public address actually forwards to
alicloud.alb.loadBalancers.where(publicNetworkAccess) { loadBalancerName }
alicloud.alb.serverGroups {
  name
  servers { serverType port ecsInstance { instanceName publicNetworkAccess } }
}

# which clients a public load balancer's listeners serve: the access control
# mode, and the lists behind it that cover every address anyway
alicloud.alb.loadBalancers.where(publicNetworkAccess) {
  loadBalancerId
  listeners { protocol port aclType acls { name entries allowsAllAddresses } }
}

# access control lists that no listener uses
alicloud.alb.acls.where(listeners == []) { name entryCount }

# the same for a classic load balancer, both directly attached backends and
# those reached through a vServer group
alicloud.slb.loadBalancers.where(publicNetworkAccess) {
  loadBalancerName
  backends { serverId ecsInstance { instanceName } }
  vServerGroups { vServerGroupName backends { serverId port } }
}

# backends left in place but taking no traffic
alicloud.nlb.serverGroups { name servers.where(weight == 0) { serverId status } }

# network ACL rules that accept traffic from anywhere, evaluated before
# security groups ever see it
alicloud.vpc.networkAcls {
  networkAclName
  ingressEntries.where(policy == "accept" && sourceCidrIp == "0.0.0.0/0") {
    protocol port description
  }
}

# which route tables send everything out through a gateway
alicloud.vpc.routeTables {
  routeTableName
  routes.where(destinationCidrBlock == "0.0.0.0/0") { nextHopType nextHopId }
}

# OSS buckets without block-public-access
alicloud.oss.buckets.where(blockPublicAccess == false) { name acl policy }

# bucket policies that grant every caller access with no limit on where
# requests come from, and the principals outside the account a policy names
alicloud.oss.buckets.where(hasWildcardPolicy) { name policyStatements { effect action resource condition } }
alicloud.oss.buckets.where(policy != "") { name hasWildcardPolicy externalPrincipals }

# buckets a browser on any site can read, and buckets with no TLS floor
alicloud.oss.buckets { name corsRules.where(allowedOrigins.contains("*")) { allowedMethods } }
alicloud.oss.buckets.where(tlsEnforced == false) { name }

# objects that can still be deleted or overwritten, and object data leaving
# the bucket
alicloud.oss.buckets.where(objectLockState == "") { name versioning }
alicloud.oss.buckets { name replicationRules { targetBucket targetLocation action } }

# a referer restriction that any client can sidestep by omitting the header
alicloud.oss.buckets.where(refererAllowList != [] && allowEmptyReferer) { name }

# access points with an internet network origin whose own policy grants a
# wildcard principal or names principals outside the account
alicloud.oss.accessPoints.where(networkOrigin == "internet") {
  name bucket { name } blockPublicAccess hasWildcardPolicy externalPrincipals
}
alicloud.oss.buckets { name accessPoints { name networkOrigin vpc { vpcId } } }

# RDS instances allowing connections from anywhere
alicloud.rds.instances.where(securityIPList.contains("0.0.0.0/0")) {
  dbInstanceId engine sslEnabled tdeEnabled
}

# container images anyone can pull, and images whose tags can be
# repointed after they were reviewed
alicloud.acr.instances {
  instanceName
  repositories.where(isPublic) { repoNamespaceName repoName }
  repositories.where(tagImmutability == false) { repoNamespaceName repoName }
}

# registries reachable from the internet with no address list in front,
# and no rule that scans an image as it arrives
alicloud.acr.instances.where(internetEndpointEnabled && internetEndpointAclEnabled == false) {
  instanceName internetEndpointDomains
  scanRules.where(triggerType == "AUTO") { ruleName scanType }
}

# replication rules that copy images into another account
alicloud.acr.instances {
  syncRules.where(crossUser) {
    syncRuleName localNamespaceName targetInstanceId targetRegionId
  }
}

# Elasticsearch clusters with a public endpoint, and what is allowed to reach them
alicloud.es.instances.where(publicNetworkAccess) {
  description esVersion protocol
  publicIpWhitelist kibanaPublicNetworkEnabled kibanaIpWhitelist
}

# clusters open to the whole internet, or serving over plain HTTP
alicloud.es.instances.where(publicIpWhitelist.contains("0.0.0.0/0")) { description }
alicloud.es.instances.where(protocol == "HTTP") { description domain diskEncrypted }

# RAM users holding administrator permissions directly
alicloud.ram.users.where(attachedPolicies.any(policyName == "AdministratorAccess")) {
  userName lastLoginDate mfaDevice
}

# who holds which access configuration on which member account
alicloud.cloudsso.directories {
  accessAssignments { principalName accessConfigurationName targetName }
}

# ActionTrail trails that are not logging
alicloud.actiontrail.trails.where(status != "Enable") { name ossBucket { name } }

# machines Security Center lists but is not actually protecting
alicloud.sas.machines.where(clientStatus != "Online") {
  instanceName ecsInstance { publicNetworkAccess }
}

# VPC reachability that security groups alone do not explain:
# transit attachments and VPN tunnels
alicloud.cen.instances { name attachments { childInstanceType childInstanceRegionId } }
alicloud.vpc.vpnConnections { name localSubnet remoteSubnet ikeEncryptionAlgorithm }
```

## Development

```bash
make providers/build/alicloud && make providers/install/alicloud
mql shell alicloud
```

Resources are defined in `resources/alicloud.lr`. After editing it, regenerate:

```bash
make providers/mqlr
./mqlr generate providers/alicloud/resources/alicloud.lr --dist providers/alicloud/resources
```

Adding a `mql<Resource>Internal` struct requires running the generator a second time so it is detected and embedded.
