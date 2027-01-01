# ADR-202612160047: Jenkins Provider Implementation

**Status:** Proposed
**Date:** 2026-08-08
**Author:** (Engineering Team)

---

## Context

Jenkins is a self-hosted automation server that runs CI/CD pipelines, and its security posture (who can administer it, which plugins are current, how agents authenticate to the controller, whether CSRF protection is on) is a common target for compliance audits. Unlike the cloud SaaS providers already in the fleet (DigitalOcean, Shodan), a Jenkins instance has no fixed API host: the connection must target a customer-supplied base URL, the same way an SSH or host-based connection targets an address rather than a bearer token alone. Authentication is HTTP Basic auth using a Jenkins username paired with a per-user API token, verified against the Jenkins Remote Access API (`/api/json` and its sub-trees) with a small read-only client on top of mql's standard HTTP client.

Jenkins exposes a rich, code-oriented data model (jobs, builds, plugins, nodes, credentials) entirely through this REST/JSON tree API, with no pagination: every list endpoint returns its full result and callers narrow the payload with a `tree=` query parameter instead of paging through it. This makes Jenkins a good test of the "single deep fetch" implementation pattern, distinct from the page-based list APIs used by DigitalOcean and most cloud providers.

Credentials stored in Jenkins (via the Credentials plugin) are modeled for inventory purposes only: this provider reads credential identifiers, type, description, domain and store so audits can assess where credentials are kept, but it deliberately never requests or stores secret material (passwords, private keys, tokens). The Credentials plugin's REST API does not return secret values to unprivileged read calls, and this provider does not attempt to elevate that boundary.

**Client selection.** Following the client-selection priority ladder (vendor SDK, then Terraform-provider-aligned generated client, then hand-written/community client), Jenkins lands on the third rung. There is no official Jenkins Go SDK published by the Jenkins project. There is also no canonical OpenAPI/Swagger spec to generate a client from: the Jenkins project has run multiple GSoC efforts toward standardizing REST API documentation as OpenAPI, but as of this writing has not shipped one, and the community `swaggy-jenkins` description is unofficial and partial, not a vendor artifact.

On the third rung the choice is between the community client `github.com/bndr/gojenkins` and a hand-written one. The first implementation used `gojenkins` and ended up calling a single function of it, `Requester.GetJSON`, while working around three of its behaviors: it decodes a response body whatever the status (a refused request arrived as `invalid character '<'`), its `Init` reads the whole root and installs loggers that write to stdout, and it runs on `http.DefaultClient`, which has no timeout and no way to set the TLS configuration. The provider only ever issues `GET <path>/api/json?tree=...` with HTTP Basic auth, so it ships its own client for that (`connection/client.go`) built on mql's standard HTTP client (`upstream.DefaultHttpClient`). That gives it the dial, TLS handshake and request timeouts, proxy selection from the environment and the operating system, a TLS 1.2 floor, an `--insecure` switch for a controller behind a private CA, a bound on the response size, and classified errors (see "Response status and permissions"), with no third-party dependency.

**Terraform provider alignment.** Rung 2's harmonization step still applies for schema modeling even though the client itself falls to rung 3: this ADR aligns resource and field naming with the community `taiidani/terraform-provider-jenkins` (github.com/taiidani/terraform-provider-jenkins), which is the most actively referenced Jenkins Terraform provider on the registry. Its `jenkins_job`, `jenkins_folder`, and `jenkins_credential` resources map directly to this ADR's `jenkins.job` and `jenkins.credential`, and its credential resource likewise exposes only identifying fields (id, scope, type) and never round-trips secret material through state in a readable form, matching this provider's read-only, metadata-only stance.

---

## Provider Metadata

| Attribute | Value |
|-----------|-------|
| **Provider Name** | `jenkins` |
| **Provider ID** | `go.mondoo.com/mql/providers/jenkins` |
| **Initial Version** | `14.0.0` |
| **Connection Type** | `jenkins` |
| **Go SDK** | none: a hand-written read-only client on mql's standard HTTP client (rung 3, no vendor SDK or canonical OpenAPI spec exists, see Context) |
| **API Type** | REST/JSON (Jenkins Remote Access API, `/api/json`) |
| **Auth** | Base URL + username + API token, HTTP Basic auth (`JENKINS_URL` / `JENKINS_USER` / `JENKINS_TOKEN` env vars, or `--url` / `--user` / `--token` flags); `--insecure` skips TLS verification |
| **Asset identity** | `//platformid.api.mondoo.app/runtime/jenkins/address/<host>[:<port>][<context path>]`, without the scheme; `asset.version` is the Jenkins core version |

---

## Directory Structure

```
providers/jenkins/
├── main.go
├── go.mod
├── go.sum
├── gen/
│   └── main.go
├── config/
│   └── config.go
├── connection/
│   ├── connection.go              # options, credentials, first request
│   ├── client.go                  # HTTP client, status classification
│   └── platform.go                # platform catalog, platform id
├── provider/
│   └── provider.go
└── resources/
    ├── jenkins.lr
    ├── jenkins.lr.go              # generated
    ├── jenkins.lr.versions        # generated
    ├── discovery.go
    ├── jenkins.go                 # root resource
    ├── jenkins_security.go        # instance security configuration
    ├── jenkins_plugin.go
    ├── jenkins_job.go
    ├── jenkins_node.go
    └── jenkins_credential.go
```

---

## Resource Schema (`jenkins.lr`)

```lr
import core

option provider = "go.mondoo.com/mql/providers/jenkins"
option go_package = "go.mondoo.com/mql/providers/jenkins/resources"
option root = "jenkins"

// Jenkins automation server
jenkins @root {
  // Base URL the connection targets, for example "https://jenkins.example.com"
  url string
  // Jenkins core version reported by the controller
  version string
  // Operating mode, either NORMAL (builds run anywhere) or EXCLUSIVE (builds only run on labeled agents)
  mode string
  // Whether the controller is in the process of shutting down for maintenance
  quietingDown bool
  // Installed plugins
  plugins() []jenkins.plugin
  // Configured jobs, including folders and pipelines
  jobs() []jenkins.job
  // Build agents and the built-in controller node
  nodes() []jenkins.node
  // Stored credential metadata, never the secret material itself
  credentials() []jenkins.credential
}

// Jenkins instance security configuration
jenkins.security @defaults("securityEnabled csrfProtectionEnabled") {
  // Whether access control (authentication and authorization) is enabled at all
  securityEnabled bool
  // Whether CSRF protection (the crumb issuer) is enabled
  csrfProtectionEnabled bool
  // TCP port accepting inbound agent connections, -1 when disabled and 0 when a random port is used
  agentPort int
}

// Plugin installed on the Jenkins controller
jenkins.plugin @defaults("shortName version") {
  shortName string
  longName string
  version string
  enabled bool
  active bool
  hasUpdate bool
  url string
  requiredCoreVersion string
}

// Jenkins job
jenkins.job @defaults("fullName class") {
  name string
  // Path-qualified job name, for example "team-a/deploy-service"
  fullName string
  url string
  // Job class, identifying the job or folder type
  class string
  buildable bool
  disabled bool
  lastBuildNumber int
  lastSuccessfulBuildNumber int
  lastFailedBuildNumber int
  description string
  // Node the last build ran on, null for a pipeline job
  node() jenkins.node
}

// Jenkins node
jenkins.node @defaults("name offline") {
  // Node name, "Built-In Node" for the controller itself
  name string
  description string
  isController bool
  offline bool
  temporarilyOffline bool
  offlineCauseReason string
  numExecutors int
  labels []string
}

// Jenkins stored credential
jenkins.credential @defaults("id typeName") {
  // Credential ID, as referenced by jobs and pipelines
  id string
  // Credential type, the display name Jenkins reports, for example "Username with password"
  typeName string
  description string
  // Credentials domain the credential belongs to, "_" for the global domain
  domain string
  // Credentials store: "system", or the full name of the folder whose store holds it
  store string
  // Folder whose store holds the credential, null for the system store
  folder() jenkins.job
}
```

The block above is abridged to names and types; `providers/jenkins/resources/jenkins.lr` carries the full doc comments.

**Fields the first draft had and the API cannot serve.** The Jenkins remote API only serves getters annotated `@Exported`, and a `tree=` request for anything else is pruned without an error, so a field built on one is always empty. That removed `jenkins.security.authorizationStrategy`, `securityRealm`, `markupFormatter`, `agentProtocols`, `agentToControllerAccessControlEnabled` and the derived `allowsAnonymousAdmin`, as well as `jenkins.node.launchMethod` and `jenkins.credential.scope`. `jenkins.security` is queried by its own path and is not a field of `jenkins`.

**Naming.** Jenkins still exports the inbound agent port as `slaveAgentPort`. The field is `agentPort`, the term Jenkins uses for it today; the old name stays only in the request.

**Typed references.** `jenkins.job.node` and `jenkins.credential.folder` are accessors to the modeled resource, not raw names. `jenkins.credential.store` stays beside `folder` because it also carries the value `system`, which names no job.

---

## Authentication

Base URL plus username and API token, HTTP Basic auth. This is closer to a host-target connection (SSH, a device address) than to the single-token pattern in `providers/shodan/connection/connection.go`: Jenkins has no fixed API endpoint, so the base URL is a required connection input, not just an auth secret.

`NewJenkinsConnection` resolves the inputs in this order: the URL from `--url`, then `JENKINS_URL`; the user and token from the connection's credentials (`--user` / `--token`), then `JENKINS_USER` / `JENKINS_TOKEN`, then a `user:token@` part of the URL. Credentials written into the URL are split off (`SplitBaseURL`) and never kept in the URL that becomes the asset's name, its platform id or an error message.

The connection's first request (`probe`) reads `/api/json?tree=mode,quietingDown`. It checks the status, checks the `X-Jenkins` header, and records the core version from that header. Jenkins sets the header on every response except the 401 of its security filter, so an answer without it means the URL is not a Jenkins controller.

**Asset identity.** The platform id is built from the controller's address: the lower-cased host, the port when it is not the default of the scheme, and the context path, for example `//platformid.api.mondoo.app/runtime/jenkins/address/jenkins.example.com:8443/ci`. The scheme is left out, so a controller scanned over `http` and over `https` is one asset. The platform comes from the provider's catalog entry and carries the core version, so `asset.version` answers for a Jenkins controller as it does for any other asset.

---

## Implementation Patterns

### Single Deep Fetch (no pagination)

Jenkins list endpoints return their full result set in one response; there is no cursor or page token to iterate. Every request uses the `tree=` query parameter to scope the payload to the fields the provider reads:

- plugins: `/pluginManager/api/json?tree=plugins[shortName,longName,version,enabled,active,hasUpdate,url,requiredCoreVersion]`. `hasUpdate` arrives already computed against the configured update center.
- nodes: `/computer/api/json?tree=computer[_class,displayName,description,offline,temporarilyOffline,offlineCauseReason,numExecutors,assignedLabels[name]]`
- security: `/api/json?tree=useSecurity,useCrumbs,slaveAgentPort`

A tree query drops a field it cannot export instead of failing. Booleans and numbers are therefore decoded into pointers, so "the controller did not report this" stays null and is not read as `false` or `0`.

### Job tree at any depth

Jobs nest in folders. One request reads eleven levels with a nested `jobs[...,jobs[...]]` tree query, which keeps the URL at about 2 KB. A folder at the last level of an answer is read again with the same query at its own endpoint (`/job/a/job/b/.../api/json`), and so on, so no depth is cut off. Measured on Jenkins 2.580.3 with thirteen nested folders: the job in the last one is listed.

A container (folder, multibranch project, organization folder) exports the `jobs` key even when it is empty, and a plain job does not. That key is what marks a job as a container; the class name is only used at the last level of an answer, where children were not requested. The tree is fetched once per connection and shared by `jenkins.jobs`, `jenkins.credentials` and `jenkins.credential.folder`.

### Typed Resource References

A job's last build records which node ran it. The raw node name is cached on the job's `Internal` struct and resolved to a `jenkins.node` through the node list, which is fetched once per connection. A pipeline build does not export `builtOn`, so its node is null; a freestyle build that ran on the controller reports the empty string, which resolves to the built-in node. An agent removed since the build is null, not an error.

A credential's folder is resolved the same way, from the job tree the credential list already read.

### Credentials Metadata Without Secrets

The Credentials plugin's REST endpoint never returns secret material to a metadata read, and the fetch never asks for it: the tree query is `credentials[id,typeName,description]`. The list covers the system store (every domain) and the store of every container. Measured on Jenkins 2.580.3: a multibranch project keeps a credential store exactly as a folder does, every container has a store even when it is empty, and a plain job answers 404 for one.

### Response status and permissions

A status that is not a success is never decoded. The client turns it into a classified error (ADR 046):

- **401**: unauthenticated, with asset scope, since every later call fails the same way.
- **403**: forbidden. The call site names the permission when it is known: Overall/Read for the first request, Overall/SystemRead for `/pluginManager`.
- **404**: not found. Jenkins answers 404 both for an endpoint that does not exist and for one it hides from the user, so only the caller can tell which (below).
- **429**, **5xx**, a timeout, a refused connection: too many requests or unavailable.
- a success that is not JSON: malformed data.

A failed TLS handshake stays unclassified: the server answered, and its certificate was not accepted.

For the system credentials store a 404 has two causes, measured on Jenkins 2.580.3: without the Credentials plugin, `/credentials` is missing as well and the list is empty; with the plugin, Jenkins hides the store from a user without Credentials/View, and the provider reports a forbidden error naming that permission. For a folder store a 404 has one cause: the user can read the folder but lacks Credentials/View on it, which happens when the folder does not inherit the global permissions. That is reported the same way, naming the folder.

A store that cannot be read fails the credential list rather than shortening it: a partial list would tell an audit that the unread stores hold nothing.

### Controller Node Detection

The built-in controller node is named differently across core versions (empty, `master`, `(built-in)`, `Built-In Node`), and an agent is free to use any of those names. The computer's class (`...MasterComputer`) decides when it is present; the name is only a fallback for an answer without a class. The controller is always surfaced as `Built-In Node`.

---

## Security Policies (MVP)

Ship as `mondoo-jenkins-security.mql.yaml`:

**Instance Security:**
- CSRF protection (crumb issuer) must be enabled: `jenkins.security.csrfProtectionEnabled == true`
- Access control must be enabled: `jenkins.security.securityEnabled == true`

**Plugin Security:**
- No installed plugin should have an available update: `jenkins.plugins.all(hasUpdate == false)`
- Every enabled plugin should be active (no broken dependency chains): `jenkins.plugins.where(enabled == true).all(active == true)`

**Credential Security:**
- Credentials should live as close to their use as possible: review `jenkins.credentials.where(folder == null)`, since a system store credential with GLOBAL scope is available to every job. The REST API does not export a credential's scope (GLOBAL or SYSTEM), so it is not a field.
- Every credential should carry a description identifying its owner or purpose: `jenkins.credentials.all(description != empty)`

**Agent Security:**
- Builds must not be schedulable on the controller node: `jenkins.nodes.where(isController == true).all(numExecutors == 0)`
- No agent should be offline for an unexplained reason: `jenkins.nodes.where(offline == true && temporarilyOffline == false).all(offlineCauseReason != empty)`

---

## Registration

Add to these files (alphabetically):

1. **`providers/defaults.go`** — Provider entry, generated by `make providers/defaults`
2. **`README.md`** — Row in provider table
3. **`DEVELOPMENT.md`** — `providers/jenkins` in `go.work` list
4. **`Makefile`** — `jenkins` in `PROVIDERS` list

---

## Build & Test

```bash
# Generate resource code
make providers/mqlr
./mqlr generate providers/jenkins/resources/jenkins.lr \
  --dist providers/jenkins/resources

# Build and install
make providers/build/jenkins && make providers/install/jenkins

# Test
export JENKINS_URL="https://jenkins.example.com"
export JENKINS_USER="svc-mondoo"
export JENKINS_TOKEN="11a2b3c4d5e6f7890abcdef1234567890"
mql shell jenkins
> jenkins.version
> jenkins.security { securityEnabled csrfProtectionEnabled agentPort }
> jenkins.plugins.where(hasUpdate == true) { shortName version }
> jenkins.jobs { fullName class buildable disabled }
> jenkins.nodes { name isController offline numExecutors }
> jenkins.credentials { id typeName description domain store folder { fullName } }
```

The unit tests replay recordings of real scans (`resources/testdata/`): the provider's own requests to Jenkins 2.580.3 controllers and the controllers' answers, as an administrator, as users with fewer permissions, without security, and with a wrong token. A request a recording does not hold fails the test.

---

## Implementation Order

1. Scaffold via `go run apps/provider-scaffold/provider-scaffold.go --path providers/jenkins --provider-id jenkins --provider-name "Jenkins"` then `cd providers/jenkins && go mod tidy`
2. Root + connection (base URL, Basic auth, validates against `/api/json`)
3. `jenkins.security` (access control, crumb issuer, agent port; highest audit value, no dependencies on other resources)
4. `jenkins.plugin` (single-fetch list, `hasUpdate` from the plugin manager tree)
5. `jenkins.node` (agents and controller, `isController` detection)
6. `jenkins.job` (jobs list, typed `node()` reference back to step 5)
7. `jenkins.credential` (metadata-only fetch from the Credentials plugin endpoint)
8. Security policies (`mondoo-jenkins-security.mql.yaml`)
9. Discovery
10. Registration (`defaults.go`, `README.md`, `DEVELOPMENT.md`, `Makefile`)

---

## References

- [Jenkins Remote Access API](https://www.jenkins.io/doc/book/using/remote-access-api/)
- [Authenticating scripted clients (API tokens)](https://www.jenkins.io/doc/book/system-administration/authenticating-scripted-clients/)
- [gojenkins](https://github.com/bndr/gojenkins) — community Go client, considered and not used (see Context)
- [taiidani/terraform-provider-jenkins](https://github.com/taiidani/terraform-provider-jenkins) — community Terraform provider this ADR's resource/field modeling aligns with
- [Swagger / OpenAPI standardization for Jenkins REST API (GSoC project idea)](https://www.jenkins.io/projects/gsoc/2025/project-ideas/swagger-openapi-for-jenkins-rest-api/) — confirms no official spec exists yet
- [Jenkins Credentials plugin](https://plugins.jenkins.io/credentials/)
- [Jenkins Security](https://www.jenkins.io/doc/book/security/)
- Reference providers: `providers/shodan/` (token auth shape, adapted here to base URL + Basic auth), `providers/digitalocean/` (single-token REST provider scaffolding)
