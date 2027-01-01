# ADR 030: Asset relationships anchored to the resource tree

## Status

Proposed. [ADR 060](060-asset-relationship-kinds.md) extends the edge with
kinds, an anchor on the carrying asset and attributes. The attributes
field is superseded; an evidence field it once added is removed (ADR 060).

## Context

The `os` provider models a large, growing family of developer/AI tools as
first-class resources (see [ADR 028](028-tool-install-indicator.md)). Several of
them expose configured **MCP (Model Context Protocol) servers** through per-tool
accessors: `claude.code.mcpServers`, `openai.codex.mcpServers`, `cursor.mcpServers`,
`github.copilot.mcpServers`, `gemini.mcpServers`, `windsurf.mcpServers`, each
returning a tool-specific `*.mcpServer` resource parsed from that tool's own config
files (`providers/os/resources/{claude_code,openai_codex,cursor,...}.go`, schema in
`providers/os/resources/os.lr`).

Today an MCP server is only a **leaf resource inside the host asset**. We want two
new capabilities:

1. **Discover MCP servers as their own assets** so cnspec can scan them (policies,
   later capability enumeration). Discovery must be opt-in — off by default, off
   under `auto`, on only when explicitly targeted or under `all` (that gating is a
   separate, already-understood piece; see Follow-Ups).
2. **Map the relationship back into the resource tree** so we know *which resource
   node* a discovered asset came from — `mcp1` from `claude.code`, `mcp2` from
   `openai.codex`, `mcp3` custom — not just "the host has some related assets."

The **future** goal that shapes this decision is cross-asset traversal in a single
query:

```
claude.code.mcpServers.first.running.tools
```

`.running` yields the MCP server as an asset; `.tools` resolves against *that
asset's* resource tree. This is federation across assets inside one query, and it is
what rules out the cheap options below.

### What we learned tracing the code

- **MRNs cannot be the join key.** Asset MRNs are assigned **upstream** by the
  Mondoo platform (`providers-sdk/v1/recording/upstream_recording.go:42`); in a
  local `mql` run there is no MRN at all
  (`apps/mql/cmd/shell.go:80`; the correlation sentinel
  `providers-sdk/v1/recording/recording.go:342` treats empty-MRN-with-platform-IDs
  as normal). A provider emitting a reference never talks to upstream about the
  referenced asset, so it cannot know that asset's MRN at emit time, and a
  referenced (child) asset's MRN is on an independent timeline — it may be assigned
  later, or never (if that discovery target is off).

- **The platform already correlates related assets with no MRN — by platform ID.**
  `inventory.Asset.RelatedAssets` (`inventory.proto:76`, field 33) is populated with
  stub assets carrying only a platform ID
  (`providers/os/provider/detector.go:138`: `&inventory.Asset{Id: ra.PlatformIDs[0]}`).
  This is the shipped rail for docker→containers, k8s→pods/namespaces, gcp, and OS
  cloud fingerprints.

- **But `RelatedAssets` is provenance-blind.** A flat
  `host.RelatedAssets: [{id: mcp1}, {id: mcp2}, {id: mcp3}]` records *that* the host
  relates to three assets and nothing about *where each hangs in the resource tree*.
  `RelatedAssets` is `[]*Asset` — the stub has only `Id`; there is no field that says
  "this one hangs off `claude.code.mcpServer/X`." It is flat, undirected, populated
  at connect/discovery time on the `Asset` struct, and shipped to the platform for
  correlation. It was never built to be produced from a query-field result, nor to be
  activated into a live connection.

So the relationship must be **anchored to the producing resource node** — the pair
`(resourceType, resourceID)` — carried on *both* sides of the join:

```
FORWARD (in-query, host policy):
  claude.code.mcpServer/X  --.running-->  asset-ref
      provenance is inherent: the field is defined ON that node, so the query path
      IS the anchor.

REVERSE (discovery, separate pass):
  discovered asset mcp1  carries  boundTo = (hostAsset, claude.code.mcpServer, X)
      provenance must be explicit, because the asset stands alone.

JOIN = match on (hostAsset, resourceType, resourceID) + child platform ID,
       NOT on a bare related-assets list.
```

The custom case (`mcp3`) is not special: any asset we support in discovery should,
going forward, be produced from *some* node in the resource tree. Absence of a
client anchor simply means it is a direct child of the host — the tuple degrades
correctly. This "everything discoverable is tree-anchored" is a direction we are
setting, not a state we reach overnight.

## Decision

Introduce a **first-class, directed asset relationship (edge)** anchored to the
resource tree, and **deprecate `RelatedAssets` in favor of it** over time.

### Edge shape (the first sketch)

```
AssetRelationship {
  // the tree anchor: the resource node that produced this edge
  fromResource: { type: string, id: string }

  // which asset the edge points at, and (later) how to reach it
  toAsset: {
    platformIds: []string        // the correlation key — reuses today's join
    connection:  Config?         // deferred: how to activate into a runtime
  }

  relation: string               // e.g. "runs", "references"
}
```

Key properties:

- **The join stays platform-ID-based.** The edge still carries the child's platform
  ID, so correlation reuses the existing, MRN-free pipeline. We are adding the
  *anchor* and (later) the *connection handle* that `RelatedAssets` structurally
  cannot hold — not inventing a new correlation primitive.

- **Produced from both directions, from one source of truth.** The reverse
  (discovery) side and the forward (`running` field) side must derive the identical
  `(resourceType, resourceID)` anchor and child platform ID. This derivation MUST be
  a single shared function called by both the resource's `__id` construction and the
  discovery pass. Drift here = silent orphans (a `running` reference that never links
  to the discovered asset). This is the single most important correctness
  invariant.

- **`RelatedAssets` becomes the degenerate edge** — no `fromResource` anchor, no
  connection. Existing producers (docker, k8s, gcp, os) keep working unchanged and
  migrate onto the new edge opportunistically. No big-bang proto break.

### The edge as built

The shape above was the sketch. This is what was built
(`providers-sdk/v1/inventory/inventory.proto`), and it is the decision:

```proto
message Asset {
  // ...
  repeated AssetRelationship relationships = 39;
}

message AssetRelationship {
  Asset  asset         = 1;  // the other asset, as a stub
  string resource_type = 2;  // the anchor resource on `asset`
  string resource_id   = 3;
}
```

- **The discovered asset carries the edge.** `relationships` is a field of
  the asset that hangs (the container, the MCP server), because that asset
  is discovered on its own and is the one that knows what it came from.
  Each record names the other asset (the host) and the resource on it that
  the carrying asset hangs off. For a container `web` on a docker host:

  ```
  container asset:
    relationships: [ { asset: <docker host>, resource_type: "docker.container", resource_id: "<id of web>" } ]
  ```

- **This record is the only place the link is stored.** The forward field
  (`docker.container.running`) returns a value that holds the anchor
  `(resource_type, resource_id)` and not the target. The target is found by
  searching for the asset whose record names that anchor on this asset
  (`providers/asset_resolver.go`). Forward and reverse are one relationship,
  not two.

- **It is a record of what discovery found, not a resolver.** The list is
  written once, by the code that creates the asset, and holds what that
  discovery pass knew. It is not the set of all relationships the asset has:
  a reference that only shows in a resource field is not in it, a link from
  another asset to this one is not in it, and nothing adds to it after
  discovery.

- **There is no way back in a query.** No MQL field reads `relationships`, so
  a query on the discovered asset cannot reach the asset it hangs off.

- **Not built from the sketch:** `relation` (every edge means "hangs off the
  anchor") and `toAsset.connection` (how to reach the target is asked for at
  connect time, see [ADR 031](031-in-query-cross-asset-traversal.md)). The
  sketch's `fromResource` is the anchor; it is stored as `resource_type` and
  `resource_id`, next to the asset that owns it.

### The edge moves to the source asset

Storing the edge on the discovered asset fits only the case where the
source's own scan creates the target. It does not fit a target that is never
scanned, or one that is scanned by something that never sees the source: the
source knows the link and the target does not, and whoever scans the target
writes its list without it. The source also holds the resource the edge
starts from, and the edge should go when a rescan of the source no longer
finds it.

So the edge is stored on the **source** asset: the asset that owns the
anchor resource. In the one case the old side worked, the same scan creates
both assets and can write it there as well.

- **Until v15, producers write both.** The discovered asset keeps its record
  as today, and the source asset carries the same edge.
- **A reader takes the source's edge when there is one** and falls back to
  the record on the discovered asset, so recordings and clients from before
  this change keep working.
- From v15 on, the record on the discovered asset is no longer written.

On the source asset the edge has a resource at each end. The message holds
both:

| End | Fields | asset and resource → asset | asset and resource → asset and resource |
|---|---|---|---|
| the resource on the source (the carrying asset) | `from_resource_type`, `from_resource_id` | set | set |
| the target asset | `asset` | set | set |
| the resource on the target asset | `resource_type`, `resource_id` | empty | set |

`from_resource_type` and `from_resource_id` are part of this edge. On a
record carried by the discovered asset (the old side, until v15)
`resource_type` and `resource_id` keep their old meaning: the anchor on the
other asset, which there is the source.

### Reading the edge: a field typed as the resource on the target

A field typed `asset<root>` ([ADR 031](031-in-query-cross-asset-traversal.md))
returns the whole target asset, and a query continues at its root. That covers
asset and resource → asset. When the edge also names a resource on the
target, the query has to find that resource again:

```
terraform.state.hclSource.rootModules.where(dir == "live/prod")
```

although the record stored on the state asset already says
`terraform.rootModule` with id `terraform.rootModule/live/prod`. The case
that was missing is asset and resource → asset and resource:

```
terraform.state.hclRootModule.dir   // "live/prod"
```

**A field of the resource on the source, typed as the resource on the target,
returns that resource, and its fields are answered on the target asset.** The
field is declared with the target resource's type, like any other field:

```
hclRootModule() @maturity("experimental") terraform.rootModule
```

No new type syntax, no annotation. Once it is read, the value *is* an ordinary
`terraform.rootModule`: blocks, `where`, `@defaults` and recording all see a
resource of that type. What differs is which runtime answers its fields, and
the engine decides that per value (ADR 031, point 5c). The type system does
not need to know, because execution reads a field's type from the schema, not
from where the value lives.

**The provider names the resource; the stored record says where it is.** The
provider answers the field with a reference to the target resource: its type
and id, exactly as the edge stores them in `resource_type` and `resource_id`.
It builds both from the same function (`HclSource.Relationship`), so the field
and the record name one resource by construction, the same parity rule as for
the anchor above. The reference is not created in the provider's runtime:
nothing on this asset can answer for it.

When the connected asset stores a traversable edge that starts from the
resource the field was read on and points at the type and id of a resource in
the value, that resource is answered on the asset the edge points at. Anything
else in the value stays on this asset. **So the edge is stored once, on the
source asset, and is the only place that says the resource lives elsewhere.**
A value naming a resource that no edge of this asset points at is an ordinary
value of this asset. An `asset<root>` value anchored on the resource on the
source follows the same edge.

**One edge per pair of resource types.** Each pair of resource types, the one
on the source and the one on the target, carries at most one edge, so the pair
of types identifies the relationship and nothing needs a relationship name.

**The inverse is the same record read from the other end.** The inverse of a
forward field is a field of the target resource, declared by hand where it is
needed and typed as a list of the source resource:

```
states() @maturity("experimental") []terraform.state
```

It lists the resources of the source type, on other assets, whose stored edge
points at this resource. Nothing is stored for it, and nothing in the schema
marks it or ties the two fields together: the field stays a plain list.

**The provider says which field is an inverse, in its implementation.** A type
alone does not say it: one type can appear in several fields, on several
call chains, that mean different things, so a rule such as "a field of type
`[]R` on `T` is the edge from `R` to `T` read backwards" is not stable. The
field's implementation asks for the inverse by naming the source type, and
the pair of types (the one it names, the one the field is read on) identifies
the edge:

```go
func (r *mqlTerraformRootModule) states() ([]any, error) {
	return plugin.RelatedSources(&r.States, "terraform.state")
}
```

The records are on the source assets, which the provider of the target asset
cannot see, so the engine answers it (ADR 031, point 5c), from the records it
can reach, with three values that mean different things:

- **null** where no other asset's records are reachable at all, for example
  on a scan of the configuration alone: whether anything points here is not
  known.
- **an empty list** where records are reachable and none points at this
  resource.
- **the list** of the source resources otherwise, each answered on its own
  asset.

For a recording that holds a configuration asset with the root modules
`live/prod` and `live/dev` and two state assets tied to `live/prod`,
`live/prod`'s `states` lists two states and `live/dev`'s is `[]`.

The value is a type and an id. How to reach the other asset is asked for at
connect time and never stored, as ADR 031 decided for `asset<root>`. No
credentials are on the value or the record.

### Scope of the first implementation slice

Deliver only:

1. **MCP-server discovery** for the `os` provider (opt-in gated per Follow-Ups).
2. **The anchored relationship**: the reverse-side anchor on discovered MCP-server
   assets, and the forward-side `running` field on the `*.mcpServer` resources
   returning the asset-reference value, both keyed on the shared-function
   `(resourceType, resourceID)` + parent-qualified platform ID.

Explicitly **defer** (design for, do not build):

- **Live cross-asset traversal** (`...running.tools`). This needs the engine to
  activate an edge's `toAsset.connection` into a runtime and route field calls to the
  referenced asset's provider (for MCP capability enumeration, the enterprise `ai`
  provider — capability enumeration lives there, not in a standalone provider). The
  edge is shaped so this is a later *capability on the same object* (populate
  `toAsset.connection` and add engine-side activation), not a redesign.
- **Full `RelatedAssets` migration** of existing providers.

## Alternatives considered

### A. Extend `RelatedAssets` in place

Add a resource anchor to field 33. Rejected as the primary mechanism:

- `RelatedAssets` is `[]*Asset`; adding an anchor means either polluting `Asset` with
  parent-relative context or wrapping the element — a proto change to a shipped field
  consumed by docker/k8s/gcp/os discovery and the platform, i.e. a broad, all-at-once
  blast radius.
- It is undirected, flat, and populated at connect time. It has no path to be
  produced from a query-field result (the forward `running` direction), and no notion
  of activation into a connection. Retrofitting `...running.tools` onto a static
  correlation list is a semantic mismatch.

The chosen approach still reuses the platform-ID *join* that `RelatedAssets` uses, so
we keep the proven part and replace only the structure that can't carry the anchor.

### B. Key the relationship on MRN

Rejected. MRNs are upstream-assigned, absent locally, unknown to the emitting
provider at emit time, and on an independent timeline for referenced assets. See
Context. Platform IDs are local, deterministic, and already the primitive the join
uses.

### C. Encode the anchor only inside the child's platform-ID string

Make the child platform ID the tree address
(`.../host/<hostPlatformID>/claude.code.mcpServer/<id>`) and recover provenance by
parsing it. Viable and cheap (rides `RelatedAssets` as-is), but the anchor is a
string convention rather than structured data, brittle to parse, and still gives no
home for the deferred connection handle. We adopt the parent-qualified platform ID as
the child's **identity**, but carry the anchor as **structured fields** on the edge
rather than relying on parsing.

### D. Keep `asset<root>` and `where` for a resource on the target

Works today, but every query restates what the record already says.

### E. A type form such as `asset<terraform>.terraform.rootModule`

Rejected: the value is an ordinary resource once it is bound, and routing is
per value, so a marker in the type adds tooling work (docs, schema diff,
`.lr.versions`, language server) and says nothing execution needs.

### F. The runtime answers any field whose type matches an edge, without the provider

Rejected for the forward field: the provider already knows the target, and
the field would change meaning when an edge appears.

Rejected for the inverse as well, in the form "a field of type `[]R` on `T` is
answered from the edges that start from `R` and point at `T`". A type is used
across call chains that mean different things, so the rule is not stable: a
second field of the same type on the same resource would be taken for the
inverse. The provider names the source type in the field's implementation
instead.

### H. An annotation in the schema that marks the inverse or pairs it with the forward field

Rejected: the pair of types already identifies the edge, and the field's
implementation already says what the field is. A mark adds tooling work and
says nothing execution needs.

### G. The provider answers with an `asset` value in a resource-typed field

Rejected: the generated field types are resources, and the wire type would
disagree with the schema.

## Consequences

- One new relationship concept to maintain alongside `RelatedAssets` during a
  migration window; two mechanisms until the migration completes.
- New plumbing on two sides: discovery emits the reverse anchor; query-field
  resolution emits the forward edge. Lifting a *field value* into a stored
  relationship is genuinely new (today relationships are only set at connect time).
- The shared ID-derivation function is a hard dependency for correctness and must be
  covered by tests on both the resource-creation and discovery paths.
- The design keeps `...running.tools` reachable without a later redesign, at the cost
  of specifying (but not building) `toAsset.connection` now.
- Cross-provider references (e.g. host → GitHub repo, where the repo is discovered by
  a different provider that never sees the host) join on the **target's own intrinsic
  platform ID**, not a host-scoped anchor. The edge representation is uniform; the
  key differs by mode (parent-qualified for parented children, target-intrinsic for
  independent assets). The reference-builder must know which mode it is minting.
- A provider exposes a resource on another asset by storing the edge on the
  source asset and answering the field with the resource the edge names. For a
  live target that has not created the resource yet it also needs
  `plugin.Runtime.FindResource` (ADR 031, point 5c).
- An engine that predates reading the edge treats the reference as a resource
  of the carrying asset, and reading a field of it fails with "resource ...
  doesn't exist". The fields that use it are experimental. Such an engine
  reads an inverse field as null.
- An inverse field answers only from records the engine can reach. On a scan
  of the target asset alone it is null, however many source assets point at
  it elsewhere.

## Follow-Ups

- **Validation has to follow the source-side edge.**
  `AssetRelationship.Validate` and `RelationshipKinds`
  (`providers-sdk/v1/inventory/asset_relationship.go`) still enforce the old
  rule: an edge with no kind must have `resource_type` and `resource_id` set
  and no rule covers the from fields. A source-side edge sets the from fields
  and may leave the target's resource empty, so it fails today. Change the
  rules with the producers, and keep accepting a record on the discovered
  asset until v15. Resolving an `asset<root>` value already takes the source's
  edge first (`runtimeForAnchor` in `providers/asset_resolver.go`, ADR 031
  point 5c).
- **Discovery gating** for `mcp-servers`: off by default and under `auto`, on only
  when explicitly targeted or under `all`. In the `os` provider the default set lives
  in `providers/os/config/config.go` and each resolver block gates on
  `stringx.Contains(targets, "all") || stringx.Contains(targets, DiscoveryMCPServers)`
  (mirrors `providers/os/resources/discovery/docker_engine/resolver.go`). Leave
  `mcp-servers` out of the config default `Discovery` list.
- Define the shared `(resourceType, resourceID)` + parent-qualified platform-ID
  derivation function and unit-test the forward/reverse parity.
- Decide `running` semantics: liveness-gated (null when the server is not actually
  up — requires process/endpoint detection) vs. always-present reference (then the
  field is `asset`/`target`, not `running`).
- Sequence the `RelatedAssets` migration for docker/k8s/gcp/os.
- Specify engine-side edge activation for the deferred `...running.tools` traversal
  (runtime spin-up/reuse for the referenced asset, routing to the enterprise `ai`
  provider).
