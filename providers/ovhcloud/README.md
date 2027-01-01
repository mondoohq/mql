# OVHcloud Provider

The `ovhcloud` provider queries the configuration and security posture of an
OVHcloud account through the OVHcloud API: account security settings (two-factor
methods, IP restrictions, sub-users, API credentials, forwarding of the audit
and API logs to a log stream), IAM policies, Public Cloud
projects (instances, security groups, users with their S3 credentials and
storage policy, object storage with its lifecycle rules, managed Kubernetes
clusters with their private network configuration, node pools and nodes,
private networks, managed databases with their users, Kafka access rules,
engine settings, databases and PostgreSQL connection pools), domains, DNS zones, dedicated servers
with their backup storage access rules and IPMI access methods, and IP blocks
with their network firewall and anti-DDoS mitigation.

It only reads (HTTP GET) and never reads secret values: API application keys,
consumer keys, OAuth2 client secrets, S3 secret keys, rescue passwords, IPMI
console sessions, database and connection pool URIs and the access certificates of
Kafka users are left out. Of an S3 credential
only the access key is read.

## Prerequisites

Network access to the API endpoint of the account's region:

| `--endpoint` | API                                  |
|--------------|--------------------------------------|
| `ovh-eu`     | `https://api.eu.ovhcloud.com/1.0`    |
| `ovh-ca`     | `https://api.ca.ovhcloud.com/1.0`    |
| `ovh-us`     | `https://api.us.ovhcloud.com/1.0`    |

## Authentication

Three methods are supported. All accept the same `OVH_*` environment variables
as the OVHcloud SDKs and CLI, and without flags or variables the provider reads
`~/.ovh.conf`.

**Application key, application secret and consumer key**

```shell
mql shell ovhcloud --endpoint ovh-eu \
  --application-key APP_KEY --application-secret APP_SECRET --consumer-key CONSUMER_KEY
```

Environment variables: `OVH_ENDPOINT`, `OVH_APPLICATION_KEY`,
`OVH_APPLICATION_SECRET`, `OVH_CONSUMER_KEY`.

> Create the application at `https://eu.api.ovh.com/createApp/` (use the `ca`
> or `us` host for those regions), then request a consumer key limited to
> `GET` on the routes the provider reads, for example `GET /*`.

**OAuth2 service account (client credentials)**

```shell
mql shell ovhcloud --endpoint ovh-eu --client-id CLIENT_ID --client-secret CLIENT_SECRET
```

Environment variables: `OVH_ENDPOINT`, `OVH_CLIENT_ID`, `OVH_CLIENT_SECRET`.

> Create the service account with `POST /me/api/oauth2/client` (flow
> `CLIENT_CREDENTIALS`) and grant its identity read actions with an IAM policy,
> for example the `*:apiovh:get` actions on the account's resources.

**OAuth2 access token**

```shell
mql shell ovhcloud --endpoint ovh-eu --access-token ACCESS_TOKEN
```

Environment variables: `OVH_ENDPOINT`, `OVH_ACCESS_TOKEN`.

> An access token obtained elsewhere, for example by an OAuth2
> authorization-code grant, is sent as a bearer token. It is short-lived and the
> provider does not refresh it, so a long scan needs a fresh token. It cannot be
> combined with the other methods.

`ovh` is accepted as an alias of `ovhcloud`.

## Usage

```shell
mql shell ovhcloud
cnspec scan ovhcloud
```

The provider emits one asset per account, with platform `ovhcloud-account` and
the asset URL `technology=saas/provider=ovhcloud/account=<nichandle>`.

## Examples

**Account two-factor and login restrictions**

```shell
mql> ovhcloud.me { nichandle twoFactorEnabled ipRestrictionDefaultRule ipRestrictions { ip rule } }
```

**API credentials that grant the whole API and never expire**

```shell
mql> ovhcloud.me.apiCredentials.where(hasWildcardRule && expiresAt == null) { id application.name lastUsedAt }
```

**API applications without any credential, and admin group members**

```shell
mql> ovhcloud.me.apiApplications.where(credentials.length == 0) { name status }
mql> ovhcloud.me.identityGroups.where(role == "ADMIN") { name members { login status } }
```

**Single sign-on that local users can bypass, and user tokens that never expire**

```shell
mql> ovhcloud.me.identityProvider { ssoServiceUrl localUsersDisabled requestSigningEnabled signingCertificateExpiresAt }
mql> ovhcloud.me.identityUsers { login tokens.where(expiresAt == null) { name createdAt lastUsedAt } }
```

**IAM policies that allow every action**

```shell
mql> ovhcloud.iam.policies.where(allowsAllActions) { name identities resources }
```

**Forwarding of the account's audit, API and IAM logs to a log stream**

```shell
mql> ovhcloud.me { auditLogForwardingEnabled apiLogForwardingEnabled }
mql> ovhcloud.me.auditLogSubscriptions { kind resourceName serviceName streamId createdAt }
mql> ovhcloud.me.auditLogKinds.where(subscriptions.length == 0) { name displayName }
mql> ovhcloud.iam { logForwardingEnabled logSubscriptions { kind serviceName streamId } }
```

A subscription sends one kind of log to a log stream; `serviceName` and
`streamId` are the destination log service and stream as the API names them
(the provider does not model log services, so both are plain strings). The
`source` field of a kind or subscription is `audit`, `api` or `iam`. Each
`...ForwardingEnabled` field reads the list of subscription ids (one call);
the subscription and kind lists read one more route per entry.

| Fields | Routes | IAM actions |
|--------|--------|-------------|
| `ovhcloud.me` `auditLogKinds` | `GET /me/logs/audit/log/kind`, `GET /me/logs/audit/log/kind/{name}` | `account:apiovh:me/logs/audit/log/kind/get` |
| `ovhcloud.me` `auditLogSubscriptions`, `auditLogForwardingEnabled` | `GET /me/logs/audit/log/subscription`, `GET /me/logs/audit/log/subscription/{subscriptionId}` | `account:apiovh:me/logs/audit/log/subscription/get` |
| `ovhcloud.me` `apiLogKinds` | `GET /me/api/log/kind`, `GET /me/api/log/kind/{name}` | `account:apiovh:me/api/log/kind/get` |
| `ovhcloud.me` `apiLogSubscriptions`, `apiLogForwardingEnabled` | `GET /me/api/log/subscription`, `GET /me/api/log/subscription/{subscriptionId}` | `account:apiovh:me/api/log/subscription/get` |
| `ovhcloud.iam` `logKinds` | `GET /v2/iam/log/kind`, `GET /v2/iam/log/kind/{name}` | `account:apiovh:iam/log/kind/get` |
| `ovhcloud.iam` `logSubscriptions`, `logForwardingEnabled` | `GET /v2/iam/log/subscription`, `GET /v2/iam/log/subscription/{subscriptionId}` | `account:apiovh:iam/log/subscription/get` |

The `/v2/iam/log` routes are in beta. A refused read fails the field with a
`Forbidden` error; it never reads as "not forwarded".

**Security group rules open to the internet**

```shell
mql> ovhcloud.cloudProjects { securityGroups { name rules.where(isOpenToInternet) { protocol portRangeMin portRangeMax } } }
```

**Kubernetes clusters with a public API server or an outdated control plane**

```shell
mql> ovhcloud.cloudProjects { kubeClusters { name version isApiServerPublic controlPlaneIsUpToDate updatePolicy } }
```

**Kubernetes private network routing, node pools that expose nodes through floating IPs, and outdated nodes**

```shell
mql> ovhcloud.cloudProjects { kubeClusters { name privateNetwork.name defaultVrackGateway privateNetworkRoutingAsDefault podsIpv4Cidr servicesIpv4Cidr } }
mql> ovhcloud.cloudProjects { kubeClusters { name nodepools.where(floatingIpAttachmentEnabled) { name flavor labels taints } } }
mql> ovhcloud.cloudProjects { kubeClusters { name nodes.where(upToDate == false) { name version status nodepool.name instance.name } } }
```

The private network configuration and the node pool fields come with the
cluster and node pool reads and need no further call or IAM action. `nodes`
reads `GET /cloud/project/{serviceName}/kube/{kubeId}/node` (IAM action
`publicCloudProject:apiovh:kube/node/get`) once per cluster, without deleted
nodes; `nodes` of a node pool and `nodepool` of a node use that list and the
node pool list of the cluster. `instance` of a node uses the instance list of
the project (`publicCloudProject:apiovh:instance/get`).

**Object storage without encryption or versioning, and public Swift containers**

```shell
mql> ovhcloud.cloudProjects { buckets { name region encryption versioning } swiftContainers.where(isPublic) { name } }
```

**Public Cloud users that hold S3 credentials, and their storage policy**

```shell
mql> ovhcloud.cloudProjects { users.where(s3Credentials.length > 0) { username roleNames s3Credentials { id } storagePolicy } }
```

These fields read `GET /cloud/project/{serviceName}/user/{userId}/s3Credentials`
(IAM action `publicCloudProject:apiovh:user/s3Credentials/get`) and
`GET /cloud/project/{serviceName}/user/{userId}/policy`
(`publicCloudProject:apiovh:user/policy/get`).

**Object storage without lifecycle rules**

```shell
mql> ovhcloud.cloudProjects { buckets.where(lifecycleRules.length == 0) { name region } }
```

**Managed databases reachable from any address**

```shell
mql> ovhcloud.cloudProjects { databases.where(allowsAnyIp) { engine description networkType } }
```

**Kafka topic and schema registry access rules, and engine settings of Kafka and OpenSearch services**

```shell
mql> ovhcloud.cloudProjects { databases.where(engine == "kafka") { description restApiEnabled schemaRegistryEnabled topicAcls { username topic permission user.status } } }
mql> ovhcloud.cloudProjects { databases.where(engine == "kafka") { users { username topicAcls { topic permission } schemaRegistryAcls { resource permission } } } }
mql> ovhcloud.cloudProjects { databases.where(engine == "opensearch") { description aclsEnabled } }
```

`restApiEnabled`, `schemaRegistryEnabled` and `aclsEnabled` are null on the
engines that do not have the setting, which are not asked. The access rule
lists are empty on engines other than Kafka. `user` of a rule and the rule
lists of a user match on `username` and use the user and rule lists of the
service, without another read.

| Fields | Routes | IAM actions |
|--------|--------|-------------|
| `restApiEnabled`, `schemaRegistryEnabled` | `GET /cloud/project/{serviceName}/database/kafka/{clusterId}` | `publicCloudProject:apiovh:database/kafka/get` |
| `aclsEnabled` | `GET /cloud/project/{serviceName}/database/opensearch/{clusterId}` | `publicCloudProject:apiovh:database/opensearch/get` |
| `topicAcls` | `GET /cloud/project/{serviceName}/database/kafka/{clusterId}/topicAcl`, `GET .../topicAcl/{aclId}` | `publicCloudProject:apiovh:database/kafka/topicAcl/get` |
| `schemaRegistryAcls` | `GET /cloud/project/{serviceName}/database/kafka/{clusterId}/schemaRegistryAcl`, `GET .../schemaRegistryAcl/{aclId}` | `publicCloudProject:apiovh:database/kafka/schemaRegistryAcl/get` |
| `user` of a rule | `GET /cloud/project/{serviceName}/database/kafka/{clusterId}/user`, `GET .../user/{userId}` | `publicCloudProject:apiovh:database/kafka/user/get` |

**PostgreSQL connection pools that name no user, and the databases of a service**

```shell
mql> ovhcloud.cloudProjects { databases.where(engine == "postgresql") { description connectionPools.where(allowsAllUsers) { name mode port sslMode database.name } } }
mql> ovhcloud.cloudProjects { databases { description logicalDatabases { name isDefault connectionPools { name user.username } } } }
```

`connectionPools` is empty on engines other than PostgreSQL and
`logicalDatabases` on engines other than PostgreSQL, MySQL and ClickHouse,
which are not asked. `database` and `user` of a pool match on the identifier
and use the database and user lists of the service, without another read.
`allowsAllUsers` is true when the pool names no user. The connection URI of a
pool is not read.

| Fields | Routes | IAM actions |
|--------|--------|-------------|
| `connectionPools` | `GET /cloud/project/{serviceName}/database/postgresql/{clusterId}/connectionPool`, `GET .../connectionPool/{connectionPoolId}` | `publicCloudProject:apiovh:database/postgresql/connectionPool/get` |
| `logicalDatabases`, `database` of a pool | `GET /cloud/project/{serviceName}/database/{engine}/{clusterId}/database`, `GET .../database/{databaseId}` | `publicCloudProject:apiovh:database/postgresql/database/get`, `publicCloudProject:apiovh:database/mysql/database/get`, `publicCloudProject:apiovh:database/clickhouse/database/get` |
| `user` of a pool | `GET /cloud/project/{serviceName}/database/postgresql/{clusterId}/user`, `GET .../user/{userId}` | `publicCloudProject:apiovh:database/postgresql/user/get` |

**Domains without a transfer lock or DNSSEC**

```shell
mql> ovhcloud.domains { name isTransferLocked dnssecState dnsZone.dnssecStatus }
```

**Dedicated servers in rescue mode or without monitoring**

```shell
mql> ovhcloud.dedicatedServers { name os monitoringEnabled isInRescueMode reverse }
```

**Backup storage access rules that allow FTP, and IPMI access methods of dedicated servers**

```shell
mql> ovhcloud.dedicatedServers.where(backupStorageEnabled) { name backupStorageAccessRules.where(ftpEnabled) { ipBlock nfsEnabled cifsEnabled applied } }
mql> ovhcloud.dedicatedServers { name ipmiEnabled ipmiAccessMethods rescueSshKeyConfigured }
```

**IPv4 blocks without an enabled network firewall, and firewall rules open to every source**

```shell
mql> ovhcloud.ips.where(version == 4 && firewalls.none(enabled)) { ip type routedToServiceName }
mql> ovhcloud.ips { ip firewalls { ip enabled rules.where(permitsAnySource) { sequence protocol destinationPort rule } } }
```

**Addresses under anti-DDoS mitigation**

```shell
mql> ovhcloud.ips { ip mitigations { ip permanent automatic state } }
```

## Resources

The resource reference is generated from `resources/ovhcloud.lr`. The entry
points are `ovhcloud` (projects, domains, zones, dedicated servers, IP blocks),
`ovhcloud.me` (account security, audit and API log forwarding) and
`ovhcloud.iam` (IAM policies and groups, IAM log forwarding).

## Verification

`mql run ovhcloud -c "ovhcloud.me.nichandle"` confirms the credentials. A field
the credentials cannot read fails with a `Forbidden` error naming the missing
IAM action, rather than returning an empty list.

## Troubleshooting

- `This call has not been granted`: the consumer key's access rules or the IAM
  policy of the service account do not cover the route. Add `GET` on it.
- `use either an application key ... or an OAuth2 client id and client secret, not both`
  (or the SDK's `can't use multiple authentication methods`): OAuth2 flags are
  set while `OVH_APPLICATION_KEY` (or the reverse) is present in the environment
  or in `~/.ovh.conf`. Unset the other method.
- Object storage regions that do not offer S3 are skipped; run with `--log-level debug`
  to see which regions were skipped and why.
