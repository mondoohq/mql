# ADR-202612250551: Shared correlation names and the Kubernetes image `runs` edge

## Status

Proposed. Date: 2026-12-25. Deciders: mql provider owners.

Builds on ADR 030 (anchored relationships) and ADR 060 (relationship kinds,
evidence and attributes). Changes neither: it adds shared names and one new
producer of ADR 030 edges.

## Context

A finding in a running workload is only actionable when it can be traced to
the image the workload runs and to the repository the image was built from.
Every producer that knows one hop of that chain must name the other end with
the same string the other end's own producer uses, or the edge joins nothing.

Two of those strings are computed in several places today:

- **Repository platform ids.** The GitHub, GitLab and Azure DevOps providers
  mint repository ids from API data (`providers/github/connection/platform.go`,
  `providers/gitlab/provider/provider.go`, `providers/azuredevops/connection/platform.go`).
  Code scanners that know a repository only by its git remote URL keep their
  own copy of a URL-to-id function. A producer that reads a repository URL
  from a cluster, a build record or an image label has no shared function to
  call.
- **The architecture key.** Container-image claims carry `arch`
  (`AssetClaimArch`) to qualify an image index digest, and finding components
  carry the same key in their identifiers, spelled as a literal.

Kubernetes discovery already emits one image asset per running digest
(`discoverContainerImages`) with the pods and their controllers in memory, but
no edge from the image to the workload that runs it.

## Decision

### 1. `providers-sdk/v1/inventory/correlation.go`

- `IdentifierArch = AssetClaimArch` (`"arch"`): the one key for the CPU
  architecture of a digest-identified image, in claims and identifiers.
- Anchor types `AnchorK8sContainer = "k8s.container"` and
  `AnchorK8sInitContainer = "k8s.initContainer"`. They are real resource types
  of the k8s provider, as ADR 060 requires of an anchor, and the anchor id is
  that resource's id, `<kind>:<namespace>:<name>/<container>`.
- `AnchoredEdge(parentPlatformID, resourceType, resourceID, evidence)`: the
  ADR 030 edge (empty kind, traversable) a child carries to a parent it names
  by a computed platform id rather than an MRN. It returns nil for an
  incomplete edge instead of one that fails `Validate`.

### 2. `providers-sdk/v1/inventory/repoid.go`

`RepositoryPlatformID(sourceURL) (id, ok)` and `ParseGitRemote(remote)`.
The function returns exactly the ids code scanners send for a remote today:
`runtime/github/owner/<o>/repository/<r>` for github.com,
`runtime/gitlab/group/<path>/project/<p>` for gitlab.com,
`runtime/azuredevops/organization/<org>/project/<p>/repository/<r>` (lower-cased,
path-escaped) for the three Azure DevOps Services URL shapes, and
`runtime/git/<host>/<owner>/<repo>` for any other host. Hosts are lower-cased,
ports and credentials dropped, and `ssh.github.com` / `altssh.gitlab.com` are
their providers' canonical hosts. A differential fuzz run against the code
scanners' copy (about 620,000 inputs) found no difference other than the one
listed below.

Owner and repository keep their case outside Azure DevOps. Known differences,
each pinned by a test, are left as they are rather than resolved here:

| Input | This function | Other producer |
|---|---|---|
| GitHub Enterprise host (`github.acme.com`, `acme.ghe.com`) | `runtime/git/<host>/...` (what code scanners send) | GitHub provider: `runtime/github/host/<host>/owner/...` |
| self-managed GitLab | `runtime/git/<host>/...` | GitLab provider: path ids without a host |
| gitlab.com | path id | GitLab provider: numeric id first, the path id second |
| owner or repository typed in another case | case kept | GitHub provider: the case the API returns |
| `dev.azure.com/<org>/_git/<repo>` (no project) | refused (`ok=false`) | code scanners' copy: `.../project/_git/...` |

The last row is a deliberate divergence: `_git` is the path word of a URL
without a project, never a project name.

### 3. The `runs` edge from Kubernetes discovery

`discoverContainerImages` resolves each pod's top-level owner (Pod →
ReplicaSet → Deployment, Pod → Job → CronJob, or the DaemonSet, StatefulSet,
ReplicaSet or Job controller; a pod with no modeled controller is its own
owner, as `podOwners` already decides for discovery). Each image asset gets one
`AnchoredEdge` per (owner, container) that runs it:

- parent: the owner's platform id from `shared.NewWorkloadPlatformId`, the
  same string the owner's own discovery emits;
- anchor: `k8s.container` or `k8s.initContainer` with the container's
  resource id;
- evidence: `RECORDED`, because the cluster API is the system of record that
  lists the container running that digest. It is not `DIGEST_EXACT`: the
  workload end is matched by ownership, not by digest.

Only containers whose status reports a digest get an edge; nothing is
inferred from a tag in a pod spec, so manifest scans emit no edge. The walk
stops at the last object it can name: a ReplicaSet missing from the list is
the parent, never a guessed Deployment name. Pods of one workload fold into
one edge per container.

No proto change: `Asset.relationships` and every field the edge uses exist.
The parent stub carries platform ids only.

## Security implications

- **Threat model:** the edge names objects of the scanned cluster by kind,
  namespace and name, which discovery already sends as asset ids and labels.
  No new data leaves the cluster. A workload owner cannot forge the edge: it
  is built from controller references and container statuses the API server
  sets.
- **Data handling:** `RepositoryPlatformID` drops URL credentials; no
  userinfo, query or fragment reaches an id.
- **Authentication and authorization:** no new RPC. The owner walk reads
  ReplicaSets and Jobs with the same list permissions discovery already uses;
  a refused list leaves the edge at the ReplicaSet or Job.
- **Supply chain:** no new dependency.

## Performance implications

- The image discovery reads the ReplicaSet list and the Job list at most once
  each, and only when a pod's controller is of that kind; with the
  `replicasets` or `jobs` targets also selected they are already cached.
  Not measured on a live cluster.
- One edge per (workload, container): a cluster with N workloads of C
  containers adds at most N·C edges per discovery, a few hundred bytes each.

## Consequences

### Positive

- A running image links to every workload container that runs it, and
  cross-asset traversal can follow the edge from the workload's container.
- Producers outside the repository providers can name a repository with the
  id code scanners already send.

### Negative

- The repository id function duplicates the code scanners' copy until they
  call it; the two must change together until then.
- The GitHub Enterprise and self-managed GitLab differences stay: an edge to
  such a repository joins the code scanners' asset, not the provider's.

### Follow-up

- Code scanners call `RepositoryPlatformID` and delete their copy.
- Settle the GitHub Enterprise id with the platform's import pipeline, then
  change both sides at once.
- A `built-from` edge from images to repositories, once a producer reads the
  source revision.

## Alternatives considered

### A new relationship kind `runs`

Rejected for now: the ADR 030 edge already says "the image hangs off this
container" and traversal follows it. A kind only the server would read adds a
registry entry without a reader.

### `DIGEST_EXACT` evidence

Rejected: only the image end is identified by digest.

### Lower-casing GitHub owners and repositories

Rejected: no producer mints such ids, so the fold would join nothing.

### The container name alone as the anchor id

Rejected: ADR 060 reads an anchor as a resource in the parent's tree, and the
container name is not that resource's id.

## References

- `providers-sdk/v1/inventory/correlation.go`, `repoid.go`
- `providers/k8s/resources/workload_owner.go`, `discovery.go` (`discoverContainerImages`)
- `providers/k8s/resources/container.go` (`getContainers`, the container id)
- ADR 030, ADR 031, ADR 060
