# HashiCorp Nomad Provider

The `nomad` provider connects to a HashiCorp Nomad cluster through the [HTTP API](https://developer.hashicorp.com/nomad/api-docs) of one agent and inventories it with read-only calls. It exposes the security configuration of the agent (ACLs, TLS on HTTP and RPC, gossip encryption), the servers and regions of the cluster, the ACL system (policies, roles, tokens, auth methods and binding rules), namespaces, node pools, jobs with their task groups and tasks, client nodes and the drivers they detected, and the Sentinel policies of Nomad Enterprise.

The provider sends GET requests only. It never returns the secret ID of a token: tokens come from the list endpoint, which carries none, and the token detail endpoint is never called. It reads only named settings out of a task's driver configuration (`image`, `privileged`, `network_mode`, `cap_add`, `volumes`) and never the task environment, both of which can carry credentials. For an auth method it reports whether an OIDC client secret is set, not the secret.

## Prerequisites

An ACL token, unless the cluster does not enforce ACLs. What the provider can read follows the token's policies:

| Reads | Endpoint | ACL needed |
| --- | --- | --- |
| `nomad.agent` | `/v1/agent/self` | `agent { policy = "read" }` |
| `nomad.servers` | `/v1/agent/members` | `agent { policy = "read" }` |
| `nomad.regions` | `/v1/regions` | none |
| `nomad.aclPolicies`, `nomad.aclRoles` | `/v1/acl/policies`, `/v1/acl/policy/:name`, `/v1/acl/roles` | management token for all; others see their own |
| `nomad.aclTokens`, `nomad.aclBindingRules`, auth method details | `/v1/acl/tokens`, `/v1/acl/binding-rules`, `/v1/acl/auth-method/:name` | management token |
| `nomad.namespaces`, `nomad.jobs` | `/v1/namespaces`, `/v1/jobs`, `/v1/job/:id` | `namespace "*" { policy = "read" }` |
| `nomad.nodes`, `nomad.nodePools` | `/v1/nodes`, `/v1/node/:id`, `/v1/node/pools` | `node { policy = "read" }`, `node_pool "*" { policy = "read" }` |
| `nomad.sentinelPolicies` | `/v1/sentinel/policies` | management token, Nomad Enterprise |

A field the token may not read returns a forbidden error, not an empty value. On a cluster without ACLs the ACL lists return a not-applicable error, and on Nomad Community Edition so do the Sentinel policies.

## Authentication

Arguments:

- `ADDRESS` - the address of a Nomad agent: a full URL, `host:port` or a host. `http` and port `4646` are assumed. Falls back to `NOMAD_ADDR`.
- `--token` - the ACL token (`NOMAD_TOKEN`).
- `--region` - the region to query, if not the region of the agent (`NOMAD_REGION`).
- `--namespace` - limit `nomad.jobs` to one namespace (`NOMAD_NAMESPACE`). Without it, jobs of all namespaces are listed.
- `--ca-cert` - the CA that signed the agent certificate (`NOMAD_CACERT`).
- `--client-cert`, `--client-key` - a client certificate, for agents with `verify_https_client` (`NOMAD_CLIENT_CERT`, `NOMAD_CLIENT_KEY`).
- `--tls-server-name` - the name to verify the agent certificate against (`NOMAD_TLS_SERVER_NAME`).
- `--insecure`, `-k` - skip TLS verification (`NOMAD_SKIP_VERIFY`).

```shell
mql shell nomad https://nomad.example.com:4646 --token TOKEN --ca-cert nomad-agent-ca.pem
```

With the environment of the Nomad CLI already set:

```shell
export NOMAD_ADDR=https://nomad.example.com:4646 NOMAD_TOKEN=... NOMAD_CACERT=nomad-agent-ca.pem
mql shell nomad
```

## Usage

```shell
mql shell nomad https://nomad.example.com:4646 --token TOKEN
```

```coffee
nomad.agent { aclEnabled tlsHttpEnabled tlsRpcEnabled tlsVerifyServerHostname gossipEncryptionEnabled }
nomad.servers { name region status version }
nomad.aclTokens.where(type == "management") { name expiresAt }
nomad.jobs { id type taskGroups { name networkMode tasks { name driver privileged } } }
nomad.nodes { name status version detectedDrivers }
nomad.job(id: "web") { namespace.name status taskGroups { name } }
nomad.job(id: "web", namespaceName: "prod") { version submittedAt aclPolicies { name } }
nomad.nodePool(name: "default") { jobs { id } nodes { name } }
nomad.aclToken(accessorId: "<accessor ID>") { name type policies { name } }
nomad.namespace(name: "default") { enabledTaskDrivers disabledTaskDrivers }
```

## Example checks

```coffee
// ACLs are enforced
nomad.agent.aclEnabled == true

// The anonymous policy grants no write
nomad.aclPolicies.where(name == "anonymous").all(writeScopes.length == 0)

// TLS on HTTP and RPC, with server hostname verification
nomad.agent { tlsHttpEnabled == true  tlsRpcEnabled == true  tlsVerifyServerHostname == true }

// Gossip between servers is encrypted
nomad.agent.gossipEncryptionEnabled == true

// No client node can run raw_exec
nomad.nodes.none(detectedDrivers.contains("raw_exec"))

// No job runs a privileged container
nomad.jobs.none(hasPrivilegedTask == true)

// Every management token expires
nomad.aclTokens.where(type == "management").all(expiresAt != null)

// No ACL policy is left unused
nomad.aclPolicies.where(job == null).all(tokens.length > 0 || roles.length > 0)
```

`nomad.agent` describes the agent the connection was made to. To check every server, connect to each of them; `nomad.servers` lists them.
