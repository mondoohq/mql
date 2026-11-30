# ADR-202611291037: Identity annotations on resources and fields

## Status

Proposed

## Context

A tool that builds an identity inventory over mql has to know, for every
provider, which resources are identities (users, roles, groups, service
accounts, credentials, registered applications), which field holds each
identity's id, name, creation time and last use, and which fields lead to its
credentials and its groups. Nothing in the schema states it. A consumer writes
that knowledge by hand, one query per provider, and the query drifts from the
schema without an error: a renamed field, or a new identity resource in a
provider release, goes unseen until someone notices the gap.

The schema already carries per-resource and per-field metadata for consumers,
so this is where the facts belong. At `f17fc88a8`:

- **Resource annotations are positional groups in the grammar.** `Resource` has,
  in order, `@defaults`, `@context`, `@maturity`, `@replaced_by`, `@global`,
  `@root` (`providers-sdk/v1/mqlr/lrcore/lr.go:145-150`). `BasicField` has
  `@maturity` and `@replaced_by`, then the type (`lr.go:241-248`).
- **They are converted and validated in `lrcore/schema.go`.** `resourceFields`
  (`schema.go:234`) and `resourceSchema` (`:275`) copy the annotations into
  `resources.Field` and `resources.ResourceInfo`. After the tree is built,
  `validateReplacedBy` (`:185`, `:319`) checks every target and collects every
  violation before failing.
- **The schema file is the proto, marshalled with `encoding/json`.** `mqlr`
  writes `json.Marshal(schema)` to `<provider>.resources.json`
  (`providers-sdk/v1/mqlr/cmd/go.go:113`), so keys are the proto names in snake
  case. An older reader ignores keys it does not know.
- **Copy and merge are by hand.** `cloneField`
  (`providers-sdk/v1/resources/schema.go:36`) and `Schema.Add` (`:68`) copy each
  member by name. A member not listed there is dropped from a merged schema
  without an error.
- **The schema-change report compares annotations** (`lrcore/diff.go:133`,
  `:172`), and the docs generator renders maturity
  (`providers-sdk/v1/mqlr/cmd/markdown.go:220`, `:306`).

## Decision

Two annotations are added to the `.lr` grammar, written into the schema, and
validated at generation. An annotation states which field holds a fact. It
never computes risk: whether an identity is an administrator, trusted from
outside, or over-privileged stays in queries and policies.

### 1. Grammar

```
// IAM user
//
// ...
private aws.iam.user @defaults("arn name createdAt") @identity("human") {
  arn @identity_field("id") string
  createdAt @identity_field("created_at") time
  groupDetails() @identity_field("member_of") []aws.iam.group
  accessKeyDetails() @identity_field("credentials") []aws.iam.user.accessKey
}
```

- **Resource.** One optional group after `@root`: `@identity("<kind>")`. The
  resource order becomes `@defaults`, `@context`, `@maturity`, `@replaced_by`,
  `@global`, `@root`, `@identity`.
- **Field.** One optional group after `@replaced_by`, before the type:
  `@identity_field("<role>")`. The field order becomes `@maturity`,
  `@replaced_by`, `@identity_field`.
- Appending the groups keeps every existing `.lr` file valid.
- An `init`, an `embed` line and an `extend` resource take neither annotation.
  On an `extend` resource `@identity` is a build error naming the resource.
- Annotations are positional, and a field annotation written after the type, an
  `init` or an `embed` does not fail to parse: it opens a field with no name.
  For `@identity_field` that would drop the role silently, so the parser refuses
  a nameless field that carries one.
- An empty kind or role (`@identity("")`) is refused, not read as absent.
- Doc comments and `.lr.versions` are unchanged. An annotation is neither a
  resource nor a field and has no version entry; which release first carries it
  is read from `Schema.provider_versions`.

### 2. Kinds and roles (closed lists)

The lists live in `providers-sdk/v1/resources/identity.go`
(`IdentityKinds`, `IdentityRoles`), beside the maturity levels, so generation and
every consumer read the same values.

| Kind | Meaning |
|---|---|
| `human` | an account a person signs in with |
| `service-account` | a non-human account with credentials of its own, created for software to use |
| `role` | an identity a principal assumes and then acts as, with no long-lived credentials of its own |
| `group` | a set of identities whose grants apply to its members |
| `workload` | the identity a running workload presents, bound to it by the platform |
| `credential` | a key, token, secret, certificate or federated credential an identity authenticates with |
| `integration` | a registered application that holds grants in the system |

The kind is the resource's modeled kind. Some resources hold several kinds per
instance (a cloud user account used only by software, a bot user); a consumer
refines per instance from field values, never from the annotation.

| Role | Holds | Allowed field type | Per resource |
|---|---|---|---|
| `id` | the canonical id: an ARN, an object id, an email | `string`, `int` | exactly one |
| `name` | the login or display name | `string` | at most one |
| `email` | the identity's email address | `string` | at most one |
| `external_id` | the id of the same principal in an external identity provider (SCIM `externalId`) | `string`, `int` | at most one |
| `enabled` | true when the identity can authenticate now | `bool` | at most one of `enabled`, `disabled`, `status` |
| `disabled` | true when the identity cannot authenticate now, for providers that report the negative | `bool` | (same) |
| `status` | the lifecycle state, written `status=<active value>`: that value means enabled, any other value disabled, null unknown | `string` | (same) |
| `created_at` | when it was created | `time` | at most one |
| `last_used` | when it last authenticated or was used, as the provider reports it | `time` | at most one |
| `expires_at` | when the credential stops being valid | `time`, only on `@identity("credential")` | at most one |
| `credentials` | the identity's credentials | list of `@identity("credential")` resources | any number |
| `member_of` | the groups the identity is a direct member of | list of `@identity("group")` resources | any number |
| `members` | the direct members of a group, the inverse of `member_of` | list of `@identity` resources, only on `@identity("group")` | any number |
| `owner` | the identity a credential or integration belongs to | `string`, `int`, an `@identity` resource, or a list of them | any number (a consumer takes the union) |

An `int` in `id`, `external_id` or `owner` is read as its decimal string. A
consumer builds group membership from either `member_of` or `members` and
dedupes.

### 3. Codegen validation

`validateIdentity` runs after `validateReplacedBy`. Every violation is its own
error, sorted and joined, so one run reports all of them, and generation fails
on any. An alias shares its target's `ResourceInfo` and is checked once, under
the canonical id.

1. A kind or role outside the lists, or an empty one.
2. `@identity_field` on a field of a resource without `@identity`; `@identity`
   on an `extend` resource.
3. A resource with `@identity` and no `id` field, or with two; two fields with
   the same single-valued role (`credentials`, `member_of`, `members` and
   `owner` may repeat).
4. A field type that does not match its role (table above). A list counts by its
   element type; a list-type resource (`microsoft.users`) counts as a list of its
   element.
5. `credentials` pointing at a resource that is not a `credential`, `member_of`
   at one that is not a `group`, `members` at an unannotated one; `owner`
   pointing at an unannotated resource or at a `credential`.
6. `credentials` or `member_of` on a `credential` resource; `expires_at` on any
   other kind; `members` on any kind but `group`.
7. More than one of `enabled`, `disabled` and `status` on one resource. A
   `status` role without a non-empty value after `=`, or `=` on any other role.
8. A role on a field with arguments, or on a deprecated field
   (`@maturity("deprecated")`). A collection cannot pass arguments, and a
   deprecated field's replacement carries the role.
9. A role on a field that can hold a value (anything but `time`, `bool` or a
   resource reference) whose name, lower-cased, contains `secret`, `password`,
   `privatekey`, `keystring`, `tokenprefix`, `tokensuffix`, `tokenlasteight` or
   `hint`, or is exactly `key`, `value` or `token`. Such fields
   (`gcp.project.apiKey.keyString`, `microsoft.passwordCredential.hint`,
   `github.deployKey.key`) stay unannotated. Times, booleans and references are
   exempt because they hold no secret whatever they are called:
   `aws.iam.user.passwordLastUsed` is the `last_used` of a user, and
   `microsoft.serviceprincipal.passwordCredentials` is a list of credential
   resources.

The checks are about shape, not meaning: a wrong field annotated as `id` with
the right type passes. Each provider change is reviewed against the provider's
API documentation and verified against a real account.

Messages follow `validateReplacedBy`, for example
`resource x.user field created: @identity_field("created_at") needs a field of type time, found string`.

### 4. Schema shape

```proto
message Identity {
  string kind = 1;
}

message ResourceInfo {
  // ...
  Identity identity = 36;
}

message Field {
  // ...
  string identity_role = 32;
}
```

In `*.resources.json`:

```json
"aws.iam.user": {
  "id": "aws.iam.user",
  "identity": {"kind": "human"},
  "fields": {
    "arn": {"name": "arn", "type": "\u0007", "identity_role": "id"}
  }
}
```

- The role is stored as written, so a status role reads
  `"identity_role":"status=Active"`; a consumer splits at the first `=`
  (`resources.SplitIdentityRole`).
- `Identity` is a message, not a string, so a later member is additive.
- Both are absent on resources and fields that are not annotated, so every
  existing `*.resources.json` regenerates unchanged. The in-memory schema is the
  same proto, so mql, a lint and any tool that loads providers read it without a
  parser.
- `cloneField` copies `IdentityRole`; `Schema.Add` copies `Identity`, on a fresh
  insert and on a merge into an existing resource, as its own message so the
  merged schema shares nothing with the per-provider one.
- **Schema-change report.** An added kind or role is additive. A removed or
  changed kind or role is breaking: a consumer collecting by role loses the fact
  with no error.
- The resource docs show the kind under the maturity line and, on identity
  resources only, an identity-role column in the field table. Every other page
  renders as before.

### 5. Collection paths (a separate change)

A consumer needs, besides the annotations, the path from a provider's start
resource to each annotated resource (`aws.iam.users`, `gitlab.group.members.user`).
A helper beside `RootReachable` in `providers-sdk/v1/resources` derives it from
the schema, so every consumer walks the same way: from the declared roots, or
from the namespace resource (`aws`, `azure`, `gcp`) of a provider that declares
none; over public, non-deprecated, argument-free resource fields, implicit fields
included; stopping at an annotated resource and reading its credentials in place;
keeping every shortest path; bounded in length. With it, generation also refuses
an `@identity` resource that has no path from any start resource, unless it is a
credential read in place under a reachable identity. That helper and rule land
in their own change, after this one.

### 6. Provider annotations (separate changes)

Each provider is annotated in its own change, one provider at a time, with the
resources it models as identities and the facts it does not model as a field of
the right type left unannotated (an email inside a `dict`, membership kept as
strings). A consumer reports such a fact as not provided, never as absent. A
resource that holds several kinds in one resource (a principal resource with a
`principalType` field) is not annotated until it is modeled per kind.

## Security implications

- **Threat model.** No new entry point. The annotations are build-time metadata
  in a file every provider already ships. Someone who can change a `.lr` file can
  already change what a provider returns.
- **Data handling.** An annotation names fields; it carries no values. It never
  marks a secret: rule 9 refuses roles on secret-shaped fields that can hold a
  value, so a consumer that reads only role fields reads less than a `{ * }`
  query would. Credential ids (an access key id, a key name) are not secrets but
  appear in breach reports; a consumer that stores them should treat them as
  sensitive.
- **Authentication and authorization.** Unchanged. Reads run under the
  connection's credentials, and a refused read stays a classified error.
- **Supply chain.** No new dependency.
- **Residual risk.** A wrong annotation (the wrong field as `id`, a credential
  given the wrong owner) makes an inventory confidently wrong. Validation catches
  type, kind and cardinality errors, not meaning; review against the provider's
  API is the second line. A field not on the deny list could still hold a
  secret, and review is the second line there too.

## Performance implications

- **Expected impact.** Codegen only; no runtime cost. No provider code path,
  query or API call changes.
- **Generation.** `validateIdentity` is linear in the number of fields, with one
  map lookup per resource reference. Not measured; the lrcore test suite runs in
  the same time before and after.
- **Schema size.** About 40 bytes per annotated resource and 30 per role
  (estimated from the JSON shape, not measured). Unannotated schemas do not
  change.
- **Regression budget.** None consumed: no scan time, memory or API budget
  changes.

## Consequences

### Positive

- One place states what an identity is in each provider, next to the field it
  describes, checked when the provider is built. A renamed or retyped field fails
  generation instead of emptying an inventory.
- Consumers derive what to read from the schema of the provider version they run
  against, so a new identity resource is picked up when its provider ships.
- Gaps are explicit and countable per provider.

### Negative

- Two more annotations in the grammar, and identity semantics that provider
  owners review on every identity resource change.
- The kind is static per resource; mixed resources need a per-instance
  refinement the annotation does not give.
- The secret-name rule is a heuristic: it can refuse an innocent string field
  (one named `hint` that is not a password hint) and cannot see a secret behind
  an innocent name.

### Follow-up

- The collection-path helper and the reachability rule (decision 5).
- Provider annotations, one provider per change (decision 6).

## Alternatives considered

### Hand-written collection queries in each consumer

Each consumer keeps a query per provider. No mql change. Rejected: the knowledge
lives outside the schema it depends on, so a renamed field, a removed field or a
new identity resource breaks the inventory with no build error, and every
consumer repeats the work per provider.

### A mapping file beside each `.lr` (`<provider>.identity.yaml`)

The same facts in a separate file, read by codegen. No grammar change. Rejected:
a second source of truth next to the schema. It is not in front of the author
who renames a field, it needs the same validation against the schema as the
annotation, and it doubles the merge surface.

### Per-provider Go interfaces

An `IdentityResource` interface in the provider SDK, implemented per resource,
returning id, name and credentials at run time. Rejected: it runs code and calls
the API to answer a question about the schema, it is invisible to tools without
a live connection (a lint, a policy build, a consumer that plans queries ahead of
a scan), and it adds Go per resource where the annotation adds one token.

### Reuse `@defaults`

`@defaults` already lists the fields that describe an instance. Rejected: it is a
display list with no roles, and changing it to serve collection would change
what every query without a projection prints.

### A name-only secret rule

Refuse a role on any field whose name looks secret, whatever its type. Rejected:
it refuses `passwordLastUsed time` and `passwordCredentials []…credential`,
which hold a time and references to credential resources, not secret values,
and are the natural `last_used` and `credentials` of their resources.

## References

- `providers-sdk/v1/mqlr/lrcore/lr.go`, `schema.go`, `diff.go`
- `providers-sdk/v1/resources/resources.proto`, `schema.go`, `identity.go`, `roots.go`
- `providers-sdk/v1/mqlr/cmd/go.go`, `markdown.go`
- ADR 031 (asset roots), ADR 040 (schema evolution)
