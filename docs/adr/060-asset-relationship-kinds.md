# ADR 060: Kinds and attributes on asset relationships

## Status

Proposed. Extends [ADR 030](030-asset-tree-anchored-relationships.md).
`evidence` is removed, see "Evidence is removed"; `attributes` is
superseded, see "Attributes are superseded" below.
Implemented in `providers-sdk/v1/inventory/inventory.proto`
(`AssetRelationship`), `asset_relationship.go` and `asset_claim.go`.

## Context

ADR 030 gave an asset its edges: `Asset.relationships` (field 39), each an
`AssetRelationship` naming the asset at the other end and the resource on it
that anchors the edge. Three producers write them today: MCP server discovery
(`providers/os/resources/mcp_discovery.go`), docker containers
(`providers/os/resources/discovery/docker_engine/container.go`) and IaC
detections (`providers/iac/connection/detection.go`). Cross-asset traversal
(ADR 031) reads them in `providers/asset_resolver.go`.

Every ADR 030 edge means the same thing: the carrying asset hangs off the
anchor resource on the other asset. Other producers report edges that mean
something else. A code scanner uploading a dataset for a repository reports
which data stores the repository declares in infrastructure as code or
connects to through a connection URL. Those edges have a meaning (declares,
connects-to), a basis (a file states it), details (the declaring resource's
address, the line), and an end that was usually never scanned: the scanner
knows a bucket name or a database endpoint, not an MRN or a platform id.

`AssetRelationship` cannot say any of that. A second edge message would give
the inventory three edge shapes (`related_assets`, `relationships`, and the
new one) and a conversion between two of them, against ADR 030's own
direction of one edge that `related_assets` folds into.

## Decision

Complete the ADR 030 edge rather than add another.

### 1. Every end is an asset stub

The other end of an edge is always an `Asset`, carrying only its identity:
`id`, `mrn`, `platform_ids`, `name` and `claims`. It is identified by the
strongest identity the producer has:

1. `mrn`, once the platform has assigned one;
2. `platform_ids`, built with the provider's own function (for AWS,
   `MondooObjectID` in `providers/aws/resources/discovery_conversion.go`),
   never retyped, so the edge joins the asset a scan discovers;
3. `claims` (field 41, `AssetClaim`), kind-tagged facts, when there is no
   canonical id. Two claim kinds are added beside `container-image`:
   - `cloud-resource`: `type` (the declaring resource type as written, e.g.
     `aws_s3_bucket`, `AWS::S3::Bucket`) and `name`;
   - `database-endpoint`: `scheme` and `host`, optionally `port` and
     `database`, from a normalized connection URL.

`ValidateClaim` checks a claim's kind, its keys, the required keys and that
no value is empty. Claims are what the server already uses to recognise the
same thing across scans; until it learns these kinds, a claim-identified end
stays unjoined (Follow-up).

### 2. Additive fields on `AssetRelationship`

```proto
message AssetRelationship {
  Asset  asset              = 1;  // unchanged
  string resource_type      = 2;  // unchanged: anchor on `asset`
  string resource_id        = 3;
  string kind               = 4;  // registered kind; empty = the ADR 030 edge
  string from_resource_type = 5;  // anchor on the carrying asset
  string from_resource_id   = 6;
  // 7 was evidence: reserved, number and name
  google.protobuf.Struct attributes = 8;  // per kind, at most 4 KiB
}
```

- The direction is fixed: from the carrying asset to `asset`. The kind says
  what that means.
- An anchor on the carrying asset is ADR 030's `fromResource`, sketched there
  and not built until now. A dataset edge anchors on the file that states it
  (`file`, the path relative to the repository root); the line is an
  attribute.
- No producer, generation, confidence or derivation inputs. A scan's producer
  is mql and a dataset's is on its upload; the others belong to edges the
  platform derives in its own store.

#### Evidence is removed

Field 7, `evidence`, and its enum `RelationshipEvidence` are removed from
`AssetRelationship`. The proto reserves the number 7 and the name
`evidence`, so no later field reuses them.

The field held one of `ATTESTED`, `DIGEST_EXACT`, `RECORDED` or
`DECLARED`, a class word for how the producer knew the relationship held.
What there was when it was removed:

- No producer set a value other than `DECLARED`. The three scan producers
  left it unset. The data-inventory dataset (ADR 061) required `DECLARED`
  on every store relationship, which already has a `declares` or
  `connects-to` kind and a `file` as its source resource, so the value
  said nothing the record did not already say.
- The only readers were two validators: `AssetRelationship.Validate`
  checked the value was a known one, and `ValidateStoreRelationship`
  checked it was `DECLARED`. Both checks are removed. Nothing ranked,
  filtered or decided by it.

A record written by an older producer that still sets field 7 decodes
without an error: the value is kept as an unknown field, and
`Validate` and the dataset's `Read` accept the record.
`TestAssetRelationshipDecodesOldEvidence` and `TestReadOldEvidence` decode
bytes marshaled with the message as it stood before the removal.

Why it was removed:

- A value names a class of basis and leaves the basis out. A `DECLARED`
  record states its basis elsewhere (the source resource, `line`,
  `resource_address`). The other three have nowhere to state theirs: no
  field holds the digest that was compared and what it was compared with,
  the system of record that listed the relationship, or the signature and
  its signer.
- `DIGEST_EXACT` is not a basis of the same sort as the others. It says
  how two ends were recognised as the same thing.
- Read as a ranking, strongest first, the four values were one order for
  every domain. The order that holds is specific to a domain. For
  Terraform it follows from which of the definition, the plan, the state
  and the running resource are known, and from when each was read. A
  recent answer from an API can be worth more than an old signed
  statement.
- The uncertainty of a declared relationship is whether its target exists
  as stated: a repository of infrastructure as code declares many things
  that may not exist, and the definition read may not be the one that was
  applied. That is a fact about the target, not a class on the
  relationship.

What replaces it: a relationship is explained by what led to it. For a
relationship one scan reports, that is the source resource, which the
record names. For a relationship worked out from several inputs, the
inputs are named, and each input is data that was reported and stored. A
producer that reasons across several files (an expression resolved through
a variable and a variable file, a value followed from a definition to a
use) reports those steps as resources, so the relationship can point at
them. Rules that weigh the inputs are written per domain by the reader.

#### Attributes are superseded

Decided 2026-12-29. The field stays on the wire until it is removed; no
new producer sets it and no reader is built on it.

What is built:

- No producer sets attributes. The records in the tests are written by
  hand ("no producer sends these yet").
- Readers: `Validate` checks keys, types and size, and the dataset code
  reads `line` as a sort key. Nothing else.

Every key is a fact about a resource, so it belongs in the resource and
not on the relationship:

| Key | What it is | Where it belongs |
|---|---|---|
| `line` | where the declaration is in the file | the context of the source resource (`terraform.context`, `file.context`, `cloudformation.context`) |
| `resource_address` | Terraform's name for the resource: module path, type and name | the block, within a root module. A block in a shared module has one address per root that uses the module |
| `root_module_dir` | the root module a block is applied from | a root module resource. One Terraform asset can hold several roots |
| `resolution` | how the target's name was read (`literal`, `tfvars`, `fields`, `placeholder-default`); the values are named and not defined | nowhere. The block has the resolved and the unresolved arguments (`arguments`, `argumentReferences`) |

What replaces it: the relationship's source is the resource that states
it, and that is all.

- A declaration in Terraform: the source is the `terraform.block`.
- A statement in a file a provider parses: the source is the parsed
  resource (a `docker.file.env`).
- A statement in a file no provider parses, found by another producer
  such as a code scanner: the producer creates a `file.context` (the file
  and the range) and names it as the source. `file.context` is private
  because a query has no reason to create one; a producer does.

The id of a `terraform.block` and of a `file.context` is the position.
When a line is inserted above, the relationship comes back under a new
source id. It is stored on the source asset, whose relationships a scan
replaces as a whole, so this is one swap.

What the Terraform provider needs, so that "this block declares this
running resource" can be followed exactly from the configuration through
the state or the plan:

1. A root module resource: its directory, its backend, its module calls
   and the blocks it applies.
2. Module calls resolved from the configuration for local sources.
   `terraform.module` is filled only from `modules.json`, which exists
   after `init`.
3. `address` on a block within a root. The instance key under `count` or
   `for_each` is exact only from state and plan; every state resource of
   a block shares the block's address before the key.
4. The tie from a state or plan to its root. The state and plan
   connections take `--hcl-source`, a path or git URL of the root
   module, or the MRN of its asset. A path gives the platform id the
   configuration scan of that path gives
   (`plugin.GitCheckout.PlatformID`: repository and path). The MRN is
   for automated callers. When the configuration was scanned at the
   repository root, the value names a root module inside that asset.
5. The workspace of a state or plan, as a flag beside `--hcl-source`,
   default `default`. Nothing in the provider knows a workspace today:
   there is no flag and no field, and two workspaces of one root written
   to the same file name in one checkout are one asset.
6. A reader for the raw `.tfstate` form, and `serial` and `lineage` on
   `terraform.state`, null for the `terraform show -json` form, which is
   the only form read today and has neither. The serial orders two
   states of one root.
7. The provider's id of a state resource (the ARN for AWS) as a typed
   field. Today it is a string inside the `values` dict.

The time of a state is its scan time. A plan carries its own
(`terraform.plan.timestamp`).

Follow-up: remove field 8, the attribute part of `RelationshipKinds` and
its checks, once the dataset records of ADR 061 name a resource as their
source.

### 3. One registry of kinds

`RelationshipKinds` in `asset_relationship.go` registers each kind with what
it allows: whether cross-asset traversal follows it, which anchors it
requires, which claim kinds may identify the other end, and its attribute
keys with their types.

| Kind | Traversable | Requires | Other end by claim | Attributes |
|---|---|---|---|---|
| (empty) | yes | anchor on `asset` | none (MRN or platform id) | none |
| `declares` | no | anchor on the carrier | `cloud-resource` | `resource_address`, `root_module_dir`, `resolution` (strings), `line` (positive integer) |
| `connects-to` | no | anchor on the carrier | `database-endpoint` | `resolution` (string), `line` (positive integer) |

`AssetRelationship.Validate` refuses an unknown kind, an end that is not a
stub or has no identity, a claim the kind does not allow, half an anchor or a
missing required one, and an attribute the kind
does not register, of the wrong type, or past 4 KiB.

`AssetRelationship.Traversable` reports whether ADR 031 follows the edge. The
resolver in `providers/asset_resolver.go` skips edges that are not, so an
edge of another kind that names the same anchor never places an asset under
a resource.

### 4. What is not an edge

A reference whose target could not be read (a name the cloud generates, an
expression that needs planning, ERB) points at nothing, so it has no other
end. It is not given an invented identity; a producer reports it as a record
of its own, outside the relationships.

### 5. Compatibility

All fields were added, and field 7 was later removed with its number and
name reserved; a record that still carries it decodes (see "Evidence is
removed"). The three producers write the empty kind and are unchanged;
their edges validate as they are. `related_assets` stays
deprecated in favor of `relationships`, as ADR 030 decided.

## Security implications

- **Threat model:** an edge is producer input. Every field is untrusted.
  Because `asset` is a full `Asset` on the wire, `Validate` refuses anything
  but identity on it: no connections or credentials, no labels or
  annotations, no nested `related_assets` tree to amplify memory on decode.
- **Data handling:** claims and attributes carry names and identifiers, never
  a credential. A producer that reads a connection URL normalizes it first
  (no user information, no query, no fragment); `database-endpoint` has no
  key that could hold them, and an unknown key is refused.
- **Authentication and authorization:** unchanged. No RPC is added.
- **Supply chain:** `google/protobuf/struct.proto` is part of the protobuf
  runtime already in use. No new dependency.

## Performance implications

- Existing producers set none of the new fields, so their assets encode to
  the same bytes.
- `Validate` clones the stub once and sizes the attributes once, both bounded.
  It runs where a producer or reader calls it, not on the scan path. Not
  measured; expected to be negligible next to decoding.

## Consequences

### Positive

- One edge type in the inventory. A scan edge and a dataset edge are read the
  same way, and a stub with a platform id joins without a conversion.
- An unscanned end is named by facts the server can match, not by a string
  only one producer understands.

### Negative

- `asset` stays a full `Asset` on the wire, so the stub rule is enforced by
  `Validate`, not the schema.
- Data-store kinds live in the inventory package. A new kind is an SDK
  change, which is the point of a registry, and its cost.

### Follow-up

- Server-side matching of `cloud-resource` and `database-endpoint` claims, so
  claim-identified ends join scanned assets.
- `related_assets` producers move onto the empty kind (ADR 030).
- Kinds for edges further producers report, each with its registry entry.

## Alternatives considered

### A separate relationship message

A first version of this ADR added `Relationship`, a record with its own end
type (`asset_mrn`, `asset`, or `external_key`). Rejected: every edge mql emits
already has a carrying asset (a scan's discovered asset, a dataset's
repository), so the message duplicated `AssetRelationship` and needed a
conversion between the two, and its follow-up was to add the same fields to
`AssetRelationship` anyway.

### `external_key` and `external_account` for unscanned ends

Rejected: a key string joins nothing and only its producer knows how to read
it. A platform id joins when the producer can compute one; claims name the
end by facts the server can learn to match. An account is part of a platform
id when it is known.

### Identity in labels, annotations or the name

Rejected: those are free-form and display fields with no defined meaning, and
free-form maps are exactly what the stub rule keeps out.

### Anchors that do not resolve

A dataset edge could anchor on a synthetic resource type. Rejected: ADR 030
and ADR 031 read an anchor as a resource in the asset's tree, and a type no
provider defines breaks that for every consumer.

## References

- [ADR 030](030-asset-tree-anchored-relationships.md): asset relationships
  anchored to the resource tree
- [ADR 031](031-in-query-cross-asset-traversal.md): in-query cross-asset
  traversal
