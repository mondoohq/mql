# ADR-202612301127: A field that returns a resource on another asset

- **Status:** Proposed
- **Date:** 2026-12-30
- **Deciders:** TBD
- **Consulted / Informed:** owners of the provider runtime, the terraform provider

## Context

[ADR 030](030-asset-tree-anchored-relationships.md) stores a relationship on
the source asset, with a resource at each end: `from_resource_type` and
`from_resource_id` name the resource on the carrying asset, `asset` the target
asset, and `resource_type` and `resource_id` the resource on the target. ADR
030 left open how such an edge is read in MQL.

[ADR 031](031-in-query-cross-asset-traversal.md) built one way to read it: a
field typed `asset<root>` returns the whole target asset, and a query continues
at its root. That covers asset and resource to asset. When the relationship
also names a resource on the target, the query has to find that resource again:

```
terraform.state.hclSource.rootModules.where(dir == "live/prod")
```

although the record stored on the state asset already says
`terraform.rootModule` with id `terraform.rootModule/live/prod`. The missing
case is asset and resource to asset and resource:

```
terraform.state.hclRootModule.dir   // "live/prod"
```

## Decision

### 1. The field is typed as the target resource, with no mark in the schema

The field that returns the resource on the other asset is declared with that
resource's type, like any other field:

```
hclRootModule() @maturity("experimental") terraform.rootModule
```

No new type syntax, no annotation. Once it is read, the value *is* an ordinary
`terraform.rootModule`: blocks, `where`, `@defaults` and recording all see a
resource of that type. What differs is which runtime answers its fields, and
llx already routes that per value: a resource that implements
`llx.RuntimeBoundResource` is answered by the runtime it names (ADR 031). The
type system does not need to know, because execution reads a field's type from
the schema, not from where the value lives.

### 2. The provider names the resource; the stored record says where it is

The provider answers the field with a reference to the target resource: its
type and id, exactly as the relationship stores them. It builds both from the
same function (`HclSource.Relationship`), so the field and the record name one
resource by construction. The reference is not created in the provider's
runtime: nothing on this asset can answer for it.

`providers.Runtime` reads every resource-valued field through one place
(`watchAndUpdateCallback`). When the connected asset stores a traversable
relationship that starts from the resource the field was read on and points at
the type and id of a resource in the value, that resource is bound to the
runtime of the asset the relationship points at (`related_resource.go`).
Anything else in the value stays on this asset.

So the relationship is stored once, on the source asset, and is the only place
that says the resource lives elsewhere. A value naming a resource that no
relationship of this asset points at is an ordinary value of this asset.

### 3. The other asset is reached as for `asset<root>`, on the first read

The target asset is found by the identity the relationship names it with:

- **From the recording**, by MRN or platform id, connected with a `mock`
  connection, as ADR 031 phase 7 does.
- **Otherwise live**: the provider that owns the resource the relationship
  starts from is asked how to reach the asset (`ResolveAsset`,
  `plugin.AssetSource`), as ADR 031 phase 8 does for an `asset<root>` value
  anchored on that resource.

The runtime is cached on the parent, owned by it, and bounded in depth and time
exactly like the runtimes `asset<root>` reaches; it is the same
`connectedRuntime`.

The connect happens when a field of the resource is first read, not when the
field that returned it is read. `terraform.state.hclRootModule != null`
connects nothing. A relationship to an asset that is neither recorded nor
reachable (a git URL or an MRN for `--hcl-source`) still returns the resource;
reading a field of it fails and says why. That is what reading through
`hclSource` does in the same situation.

### 4. The resource is found on the other asset by its type and id

A recording replays the resource by its id. A live provider has usually not
created it: on the configuration asset nothing listed the root modules yet. So
`plugin.Runtime` gains an optional `FindResource(runtime, name, id)`, which
`plugin.Service.GetData` asks when a resource is not in the runtime's cache. A
provider sets it for the resources other assets can name by id; the terraform
provider finds `terraform.rootModule` by building the root modules the way
`terraform.rootModules` does.

It is asked before the existing search of the provider's other runtimes,
because a resource with the same id there can belong to another asset (two
configurations each have a `terraform.rootModule/.`).

### 5. `asset<root>` reads the source's record first

ADR 030 says a reader takes the source's edge when there is one. Resolving an
`asset<root>` value whose anchor is the resource a relationship of this asset
starts from now follows that relationship, and shares the runtime with the
resources it points at. `hclSource` and `hclRootModule` of one state reach one
configuration runtime. Without such a record, resolution is unchanged: the
record on the discovered asset, then the provider.

### 6. A foreign runtime's binding is kept

llx binds every resource a foreign runtime returns to that runtime, so a chain
that crossed into another asset stays there. A resource that runtime already
bound to a third asset keeps its binding.

### 7. The inverse is an ordinary field

Each pair of resource types carries at most one relationship, so the pair of
types identifies it. The inverse of a forward field is a field of the target
resource, declared by hand where it is needed, typed as a list of the source
resource (`terraform.rootModule.states`), and answered by reading the same
stored record from the other end: which resources of the source type point at
this resource. Nothing is stored for it and nothing in the schema ties the two
fields together. It can be answered only where the records of the source
assets are reachable; a scan of the configuration asset alone does not hold
them. It is not built by this decision.

## Security

The value is a type and an id. How to reach the other asset is asked for at
connect time and never stored, as ADR 031 decided for `asset<root>`. No
credentials are on the value or the record.

## Performance

A resource-valued field read checks the connected asset's relationships only
when the value holds a resource, and finds none on almost every asset. The
connect is deferred to the first field read and cached per target asset and
source resource.

## Consequences

- A provider exposes a resource on another asset by storing the relationship
  and answering the field with the resource it names. It needs `FindResource`
  for a live target that has not created the resource.
- An engine that predates this treats the reference as a resource of the
  carrying asset, and reading a field of it fails with "resource ... doesn't
  exist". The fields that use it are experimental.
- Replaying a recorded target needs that provider's `MockConnect`. The
  terraform provider has none yet, so a recorded configuration asset is not
  reachable through `hclSource` or `hclRootModule` today; the mechanism reads
  the recording, and the provider is the gap.

## Alternatives considered

- **Keep `asset<root>` and `where`.** Works today, but every query restates
  what the record already says.
- **A type form such as `asset<terraform>.terraform.rootModule`.** Rejected:
  the value is an ordinary resource once bound, and routing is per value, so a
  marker in the type adds tooling work (docs, schema diff, `.lr.versions`,
  language server) and says nothing execution needs.
- **The runtime answers any field whose type matches a relationship, without
  the provider.** Rejected for the forward field: the provider already knows
  the target, and a field would change meaning when a relationship appears.
- **The provider answers with an `asset` value in a resource-typed field.**
  Rejected: the generated field types are resources, and the wire type would
  disagree with the schema.
- **A new plugin RPC to fetch a resource by id.** Rejected for an optional hook
  in the existing `GetData` path, which every provider already serves.
- **Connect when the field is read.** Rejected: it connects for a null check,
  and an unreachable target would fail the field instead of the read.
