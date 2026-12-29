# Scaleway Provider

The `scaleway` provider connects to a Scaleway organization and inventories its
identity and compute posture through read-only API calls: the organization's
login and security settings, its projects, IAM users (with MFA status), API key
metadata, applications, groups and policies, the Instance servers, security
groups, flexible IPs, volumes and snapshots, the Public Gateways and the load
balancers (frontends, backends, certificates) and Redis clusters of every zone,
and the Object Storage buckets, Container Registry namespaces and images, VPCs and their Network ACLs,
Private Networks, Kubernetes Kapsule clusters and pools, and managed PostgreSQL
and MySQL instances of every region.

## Prerequisites

An API key whose bearer (a user or an IAM application) has read access to what
you want to query. The `IAMReadOnly`, `ProjectReadOnly`, `InstancesReadOnly`,
`ObjectStorageReadOnly`, `ContainerRegistryReadOnly`, `VPCReadOnly`,
`VPCGatewayReadOnly`, `KubernetesReadOnly`, `LoadBalancersReadOnly`,
`RelationalDatabasesReadOnly`, `RedisReadOnly`, `AuditTrailReadOnly`,
`SecretManagerReadOnly`, `KeyManagerReadOnly`, `FunctionsReadOnly`,
`ContainersReadOnly`, `BlockStorageReadOnly` and `DomainsDNSReadOnly` permission sets, scoped to the organization, cover
everything the provider reads. `AuditTrailReadOnly` is needed only for `lastActivity` and `auditTrails`.

## Authentication

Arguments:

- `--access-key` - the access key of the API key (env: `SCW_ACCESS_KEY`)
- `--secret-key` - the secret key of the API key (env: `SCW_SECRET_KEY`)
- `--organization-id` - the organization to query (env: `SCW_DEFAULT_ORGANIZATION_ID`).
  When it is not set, the provider reads it from the user or application that
  bears the API key, which needs `IAMReadOnly`.
- `--project-id` - the default project of the API client (env: `SCW_DEFAULT_PROJECT_ID`)
- `--profile` - the Scaleway CLI profile to read the API key and defaults from
  (env: `SCW_PROFILE`), see below
- `--zones` - restrict the zones queried for Instance resources, for example
  `fr-par-1,nl-ams-1` (env: `SCW_ZONES`). By default every zone is queried.
- `--regions` - restrict the regions queried for regional resources (Object
  Storage, Container Registry, VPCs, Private Networks, Kapsule), for example
  `fr-par,nl-ams` (env: `SCW_REGIONS`). By default every region is queried.

```shell
mql shell scaleway --access-key SCWXXXXXXXXXXXXXXXXX --secret-key <secret> --organization-id <org-id>
```

With the same environment variables the Scaleway CLI and Terraform provider read:

```shell
export SCW_ACCESS_KEY=SCWXXXXXXXXXXXXXXXXX
export SCW_SECRET_KEY=<secret>
export SCW_DEFAULT_ORGANIZATION_ID=<org-id>
mql shell scaleway
```

### Scaleway CLI profiles

Without `--access-key` and `--secret-key` and without `SCW_ACCESS_KEY` and
`SCW_SECRET_KEY`, the provider reads the API key the Scaleway CLI saved with
`scw init`, from `~/.config/scw/config.yaml` (`$XDG_CONFIG_HOME/scw/config.yaml`
when set, or the file `SCW_CONFIG_PATH` names). It uses the profile named by
`--profile`, else `SCW_PROFILE`, else the file's `active_profile`, else the
default profile:

```shell
scw init
mql shell scaleway
mql shell scaleway --profile staging
```

The key is taken from the first of: the flags, the `SCW_*` environment
variables, the CLI profile. The profile's `default_organization_id`,
`default_project_id`, `default_region` and `default_zone` fill only what the
flags and environment variables leave unset. A profile named with `--profile`
or `SCW_PROFILE` that does not exist or has no API key is an error.

The API key of a profile is sent only to the profile's `api_url` (by default
`https://api.scaleway.com`) and `s3_endpoint`. When `SCW_API_URL` or
`SCW_S3_ENDPOINT` names a different endpoint, the provider stops with an error.

> Create an API key in the Scaleway console under **IAM > API keys**. The
> provider never reads the secret key of any API key it lists; it reports only
> their metadata.

## Usage

```shell
mql shell scaleway
```

## Examples

**IAM users without MFA**

```shell
mql> scaleway.iamUsers.where(mfaEnabled == false) { email type lastLoginAt }
```

**API keys that never expire**

```shell
mql> scaleway.iamApiKeys.where(expiresAt == null) { accessKey description user.email application.name }
```

**IAM applications that made no API call in the last 90 days**

```shell
mql> scaleway.iamApplications.where(lastActivity == null) { name apiKeys { accessKey expiresAt } }
```

`lastActivity` on a user or an application is the newest Audit Trail event the
principal made, from the 90 days Audit Trail keeps. Audit Trail records the
principal of a call, not the API key it used, so activity is per user or
application rather than per key.

**Regions whose Audit Trail is not forwarded to Cockpit, or has no enabled alert rule**

```shell
mql> scaleway.auditTrails { region cockpitForwardingEnabled alertRules.where(enabled).length customAlertRules.where(enabled).length }
```

**Audit Trail exports whose last run failed**

```shell
mql> scaleway.auditTrails { exportJobs.where(lastStatus == "failure") { name lastRunAt bucket.name } }
```

**Secrets that are not protected from deletion, and keys that are not rotated**

```shell
mql> scaleway.secrets.where(protected == false) { name path region }
mql> scaleway.keyManagerKeys.where(state == "enabled" && rotationEnabled == false) { name algorithm rotatedAt }
```

Secrets are read as metadata only: their values are never requested.

**Public functions and containers, and those that accept plain HTTP**

```shell
mql> scaleway.functions.where(privacy == "public" || httpsOnly == false) { name region privacy httpsOnly }
mql> scaleway.containers.where(privacy == "public" || httpsOnly == false) { name image privacy httpsOnly }
```

Only the names of environment variables are read, never their values.

**Functions on a runtime that reached end of life, and function tokens that never expire**

```shell
mql> scaleway.functions.where(runtimeEndOfLife == true) { name region runtime runtimeStatus runtimeStatusMessage }
mql> scaleway.functionTokens.where(neverExpires == true) { id description status function { name } namespace { name } }
```

Only the metadata of a token is read, never its value.

**Domains without DNSSEC, transfer lock or automatic renewal**

```shell
mql> scaleway.domains.where(dnssecEnabled == false || transferLocked == false || autoRenewEnabled == false) { name dnssecStatus eppCodes expiresAt }
```

**Custom images that every Scaleway customer can use, and what servers boot from**

```shell
mql> scaleway.instanceImages.where(public) { name zone fromServer.name }
mql> scaleway.instanceServers { name image { name public createdAt } }
```

**Policies that grant full access on the whole organization**

```shell
mql> scaleway.iamPolicies { name rules.where(permissionSetsScopeType == "organization" && permissionSetNames.contains("AllProductsFullAccess")) }
```

**Security groups open to the internet**

```shell
mql> scaleway.instanceSecurityGroups.where(openToInternet) { name zone inboundDefaultPolicy servers.length }
```

**Inbound rules admitting the internet on SSH**

```shell
mql> scaleway.instanceSecurityGroups { name rules.where(openToInternet && destPortFrom == 22) }
```

**Public buckets**

```shell
mql> scaleway.objectBuckets.where(isPublic) { name region project.name aclGrants policy }
```

**Buckets without versioning**

```shell
mql> scaleway.objectBuckets.where(versioningEnabled == false) { name region }
```

**Public registry namespaces and images**

```shell
mql> scaleway.registryNamespaces { name isPublic images.where(isPublic) { name visibility } }
```

**Public Gateway bastions reachable from the internet, and port forwarding**

```shell
mql> scaleway.publicGateways { name zone bastionOpenToInternet allowedIpRanges patRules { publicPort privateIp privatePort } }
```

**Servers and the Private Networks they are attached to**

```shell
mql> scaleway.instanceServers { name publicIps.length privateNetworks { name ipv4Subnet vpc.name } }
```

**Kubernetes clusters: version end of life, auto-upgrade and API server exposure**

```shell
mql> scaleway.k8sClusters { name version versionEndOfLifeAt autoUpgradeEnabled apiServerOpenToInternet pools { name publicIpDisabled autohealing } }
```

**Load balancer frontends without TLS, legacy TLS levels, and backends that skip certificate checks**

```shell
mql> scaleway.loadBalancers { name sslCompatibilityLevel frontends.where(tlsEnabled == false) { name inboundPort } backends.where(ignoreSslServerVerify) { name } }
mql> scaleway.loadBalancers { name certificates { commonName notAfter } privateNetworks { name } }
```

**Databases: backups, encryption, public endpoints and ACLs**

```shell
mql> scaleway.rdbInstances { name engine backupDisabled backupRetentionDays encryptionAtRest hasPublicEndpoint aclOpenToInternet certificateExpiresAt }
mql> scaleway.redisClusters { name tlsEnabled hasPublicNetwork aclOpenToInternet }
```

**What runs on each Private Network**

```shell
mql> scaleway.privateNetworks { name instanceServers { name } k8sClusters { name } loadBalancers { name } rdbInstances { name } redisClusters { name } }
```

**Organization security settings**

```shell
mql> scaleway.organization { name loginPasswordEnabled loginSamlEnabled maxApiKeyExpirationSeconds loginAttemptsBeforeLocked }
```

## Resources

The root `scaleway` resource lists everything else. Organization-wide resources
(`projects`, `iamUsers`, `iamApiKeys`, `iamApplications`, `iamGroups`,
`iamPolicies`) are read once; zonal Instance resources (`instanceServers`,
`instanceSecurityGroups`, `instanceIps`, `instanceVolumes`, `instanceSnapshots`,
`instanceImages`)
are collected from every zone and carry their `zone`; regional resources
(`objectBuckets`, `registryNamespaces`, `vpcs`, `privateNetworks`,
`k8sClusters`, `rdbInstances`, `auditTrails`, `secrets`, `keyManagerKeys`,
`functionNamespaces`, `functions`, `functionTokens`, `containerNamespaces`, `containers`) are
collected from every region and carry their `region`; `domains` and `dnsZones`
are global; `blockVolumes`, `blockSnapshots`, `publicGateways`, `loadBalancers` and `redisClusters` are zonal.
Buckets are listed once per project and region, since Object Storage scopes a
listing to one project. References between them are typed:
`server.securityGroup`, `server.publicIps`, `apiKey.user`,
`policy.rules.projects` and so on.

## Verification

```shell
mql run scaleway -c "scaleway.organization.id"
mql run scaleway -c "scaleway.zones"
```

A list field that fails with a `forbidden` error names the permission set the
API key is missing. A zone that refuses a call is skipped, so the other zones'
results are still reported.
