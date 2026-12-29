# Linode Provider

The `linode` provider connects to a Linode (Akamai Cloud Computing) account
and inventories its security posture and configuration through read-only API
calls: account settings, users and their two-factor authentication, the
profile of the authenticated user (trusted devices, authorized OAuth apps, SSH
keys, Lish access), personal access tokens, compute instances, Cloud Firewalls, LKE clusters,
NodeBalancers, Object Storage, Block Storage volumes, StackScripts, managed
databases, VPCs, DNS domains, recent account events, the login history
of the account's users, and service transfers.

## Prerequisites

A Linode personal access token. Read-only scopes are enough. Grant
`read_only` on each area you want to scan:

| Scope                     | Resources                                                     |
| ------------------------- | ------------------------------------------------------------- |
| `account:read_only`       | `linode.account`, `linode.users`, `linode.tokens`, `linode.profile`, `linode.logins`, `linode.serviceTransfers` |
| `linodes:read_only`       | `linode.instances`                                            |
| `firewall:read_only`      | `linode.firewalls`, the default firewalls of `linode.account` |
| `lke:read_only`           | `linode.lkeClusters`                                          |
| `nodebalancers:read_only` | `linode.nodeBalancers`                                        |
| `object_storage:read_only`| `linode.objectStorageBuckets`, `linode.objectStorageKeys`     |
| `volumes:read_only`       | `linode.volumes`                                              |
| `stackscripts:read_only`  | `linode.stackScripts`                                         |
| `databases:read_only`     | `linode.databases`                                            |
| `vpc:read_only`           | `linode.vpcs`                                                 |
| `domains:read_only`       | `linode.domains`                                              |
| `events:read_only`        | `linode.events`                                               |

A field whose scope the token lacks reports a forbidden error that names the
missing scope. User grants are only readable by an unrestricted user.

## Authentication

Arguments:

- `--token` - the personal access token. Without it, the provider reads the
  `LINODE_TOKEN` environment variable (the name linodego and the Terraform
  provider use), then `LINODE_CLI_TOKEN` (the name linode-cli uses).
- `--as-user` - the linode-cli user whose stored token to use (see below).

```shell
mql shell linode --token LINODE_TOKEN
```

```shell
export LINODE_TOKEN=...
mql shell linode
```

### linode-cli

If you use [linode-cli](https://github.com/linode/linode-cli), the provider
reuses its login. Once `linode-cli configure` has run, no token flag or
variable is needed:

```shell
linode-cli configure
mql shell linode
```

To use a linode-cli user other than the default one, pass `--as-user`, as you
would for linode-cli:

```shell
mql shell linode --as-user staging
```

The provider reads linode-cli's config file from the same place linode-cli
does: `LINODE_CLI_CONFIG` when set, else `~/.linode-cli` when it exists, else
`$XDG_CONFIG_HOME/linode-cli` or `~/.config/linode-cli`. It never writes to
the file. The token goes only to the API that linode-cli uses it with (the
user's `api_host` and `api_scheme`, default `https://api.linode.com`). The
config is read only when you run the CLI; a scan from an inventory file uses
the token in the inventory or the environment.

### Token precedence

The first source that has a token is used:

1. `--token`
2. `LINODE_TOKEN`
3. `LINODE_CLI_TOKEN`
4. The linode-cli user named by `--as-user`, else linode-cli's default user

A user named with `--as-user` that has no token in the linode-cli config is
an error, so a scan never falls back to another account.

> Create a token in Cloud Manager on the API Tokens page of your profile.

## Usage

```shell
mql shell linode
cnspec scan linode
```

The provider never reads secret values: no token values, Object Storage
access or secret keys, NodeBalancer TLS private keys, or LKE kubeconfigs.

## Examples

**Instances without a Cloud Firewall**

```shell
mql> linode.instances.where(firewalls.length == 0) { id label region }
```

**Firewalls that accept inbound traffic by default or from any address**

```shell
mql> linode.firewalls.where(inboundPolicy == "ACCEPT" || inboundRules.any(action == "ACCEPT" && openToAnyAddress)) { label inboundPolicy }
```

**Users without two-factor authentication**

```shell
mql> linode.users.where(twoFactorEnabled == false) { username restricted }
```

**Tokens with full access or without an expiry**

```shell
mql> linode.tokens.where(hasFullAccess || expiresAt == null) { label scopes expiresAt }
```

**Third-party apps with full access, and trusted devices that skip two-factor authentication**

```shell
mql> linode.profile.authorizedApps.where(hasFullAccess) { label website expiresAt }
mql> linode.profile.trustedDevices { userAgent lastRemoteAddress expiresAt }
```

**Lish console access that accepts a password, and weak SSH keys**

```shell
mql> linode.profile { lishAuthMethod != "password_keys" }
mql> linode.profile.sshKeys.where(algorithm == "ssh-dss" || algorithm == "ssh-rsa" && bits < 3072) { label algorithm bits }
```

**Instances with backups disabled**

```shell
mql> linode.instances.where(backupsEnabled == false) { label region }
```

**LKE clusters whose control plane accepts any address**

```shell
mql> linode.lkeClusters.where(controlPlaneAclEnabled == false) { label k8sVersion highAvailability }
```

**LKE node pools without a Cloud Firewall**

```shell
mql> linode.lkeClusters { label nodePools.where(firewall == null) { id type count } }
```

**Instances a firewall protects**

```shell
mql> linode.firewalls { label linodes { label region } }
```

**Account events with the user who caused them**

```shell
mql> linode.events { action createdAt username user.twoFactorEnabled }
```

**LKE clusters on a Kubernetes version LKE no longer offers, or with a control plane open to any address**

```shell
mql> linode.lkeClusters.where(k8sVersionSupported == false || controlPlaneAclUnrestricted) { label k8sVersion latestK8sVersion apiEndpoints }
```

**Pending service transfers this account sent**

```shell
mql> linode.serviceTransfers.where(status == "pending" && outgoing) { expiresAt instances { label } }
```

**Public Object Storage buckets**

```shell
mql> linode.objectStorageBuckets.where(acl == /public/) { label region acl }
```

## Resources

The root `linode` resource lists everything in the account; `linode.account`
(also reachable as the root's `account` field) holds the account and its
settings. The field reference is generated from the
`.lr` schema.

`linode.events` reads the events of the last 30 days, newest first, and at
most 500 of them.
