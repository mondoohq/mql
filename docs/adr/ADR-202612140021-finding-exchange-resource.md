# ADR-202612140021: A core `finding.exchange` resource for findings stated by a query

## Status

Proposed

## Context

`vulnerability.exchange(id: ..., source: ...)` is a core resource that lets a
query say "this asset has vulnerability X according to source Y". A query
returns these records, and any consumer of the scan results, the Mondoo
Platform among them, reads them from the results and stores them as
vulnerabilities.

There is no counterpart for findings that are not vulnerabilities: a malware
match, a threat indicator, an exposed secret, a security issue a third-party
scanner reported. Provider data that describes such a finding today stays a
provider-specific record. A YARA match, a secret detector hit and a Security
Hub finding each have their own resource and their own field names, so a
consumer that wants to treat them as findings needs one mapping per provider
and per resource.

The shape such a finding should have already exists in this repository: the
Finding Exchange (FEX) types in `providers-sdk/v1/upstream/fex/fex.proto`
(`FindingExchange`, `FindingDetail`, `Evidence`, `File`, `SeverityRating`,
`Reference`). They are public, and consumers already map findings onto them.

## Decision

Add a core resource `finding.exchange`, marked `@global` and
`@maturity("experimental")`, the findings counterpart of
`vulnerability.exchange`. A query builds it from any provider's data with
named arguments. With `someprovider.scan(path).result` standing for any
provider resource that lists rule matches:

```
someprovider.scan(path: "/tmp").result {
  finding.exchange(source: "yara", ref: rule, category: "malware",
    severity: severity, summary: rule, description: description,
    references: [reference], filePath: path, fileSha256: sha256)
}
```

### Fields

| field | type | FEX counterpart |
|---|---|---|
| `id` | string | `FindingExchange.id` |
| `source` | string | `Source.name` |
| `ref` | string | `FindingExchange.ref` |
| `category` | string | `FindingDetail.category` |
| `severity` | string | `Severity.rating` (`SeverityRating`) |
| `summary` | string | `FindingExchange.summary` |
| `description` | string | `FindingDetail.description` |
| `references` | []string | `Reference.url` |
| `filePath` | string | `Evidence.file.path` |
| `fileSha256` | string | `Evidence.file.sha256` |
| `properties` | map[string]string | `FindingDetail.properties` |

The names follow FEX so a consumer maps each field onto FEX without a
translation table. `category` takes the `FindingDetail.Category` names and
`severity` the `SeverityRating` names, lowercase and without the enum
prefix:

- category: `security`, `vulnerability`, `advisory`, `threat`, `malware`,
  `informational`, `secret`
- severity: `critical`, `high`, `medium`, `low`, `none`. The words `info` and
  `informational`, which many rule formats use for the lowest level, are
  read as `none`.

The empty string stands for the `UNSPECIFIED` value of each enum.

### Construction rules

- `source` and `ref` are required. An empty or missing value is an error.
- Every other field is optional. A field that is not given, or is given as
  null, reads as an empty value: `""`, `[]` or `{}`.
- `source`, `category`, `severity` and `fileSha256` are trimmed and
  lowercased. `ref` is trimmed and keeps its case, because rule names are
  case-sensitive in most producers.
- A `category` or `severity` outside the sets above is an error that names
  the allowed values. A policy author sees the mistake when the query runs,
  not later as a finding a consumer drops or misfiles.
- Empty entries in `references` are dropped, so `references: [reference]`
  with an unset `reference` reads as `[]`.

### Identity

`id` identifies the finding within its source. When the query gives one, it
is kept. When it does not, `id` is derived: the first 16 hex characters of
the SHA-256 digest of `ref`, `filePath` and `fileSha256`, joined by NUL. The
same rule matching the same file yields the same id in every scan, and a
consumer reads a stable identifier from the `id` field instead of computing
one.

The resource cache key combines source, ref and id, with source and ref
length-prefixed (`4:yara/15:EICAR_Test_File/1a2b...`). A key made from the id
alone, as `vulnerability.exchange` uses, would merge two findings with the
same id from different sources or rules, and the second would report the
first one's values. The key is computed in the resource's `id()` method,
which the generated create function calls for both `NewResource` and
`CreateResource`, so the key and the normalised fields are the same whichever
path builds the resource.

### What it does not do

The resource does not upload, send or store anything. It is query data: a
consumer reads it from the scan results like any other resource value. It
performs no network access and runs no commands; it only validates and
normalises its arguments.

## Security implications

Every value of a `finding.exchange` comes from the scanned system or from a
provider reading it: rule names, descriptions, file paths, URLs and
properties are attacker-influenced on a compromised asset. Consumers must
treat them as untrusted input. In particular, `references` are not checked
to be well-formed or safe URLs, `summary` and `description` may contain
markup, and `filePath` may contain any byte a file name can hold. The
resource adds no new data path off the asset: it reshapes values a query can
already return.

Validation of `category` and `severity` limits those two fields to fixed
sets, so a consumer can switch on them without handling arbitrary strings.

## Performance implications

Construction only: trimming and lowercasing a few strings and, when no id is
given, one SHA-256 over a short input. No I/O, no lookups. A query that
builds one finding per match costs one resource per match, the same as
returning the match itself.

## Consequences

### Positive

- Any provider's data can become a finding through a query, without a
  finding resource in each provider.
- Consumers read one shape for every source, and that shape maps onto FEX
  field by field.
- Stable ids let a consumer recognise the same finding across scans.

### Negative

- The field set covers one file per finding. Findings about a process, a
  network connection, a container or a registry key have no typed evidence
  field yet; a query puts those details in `properties`.
- Two findings with the same source, ref, file path and file digest and no
  explicit id get the same id and are one resource. A query that needs them
  apart must pass an `id`.
- The allowed categories are the FEX set. "misconfiguration" is not one of
  them; such a finding uses `security`.

### Follow-up

- Typed evidence beyond files, once a first set of producers shows which
  kinds are needed.
- A `confidence` field matching FEX `Confidence`, when a producer reports it.

## Alternatives considered

### Each provider defines its own finding resource

Each provider would expose findings in its own shape. Consumers would still
need one mapping per provider, which is the problem this resource removes,
and a query could not turn the data of a provider without such a resource
into a finding at all.

### Providers return serialized FEX documents

A provider field could return a FEX `FindingExchange` as protobuf or JSON.
The value would be opaque to MQL: a query could not filter on severity,
assert on category, or combine fields from different resources into one
finding. A policy author could not see or test what is produced.

### One resource per evidence kind

`finding.exchange.file`, `.process`, `.connection` and so on would model FEX
`Evidence` completely. That is many resources and fields to design, version
and keep stable before any producer uses them. A first version with file
evidence and free-form properties covers the producers that motivate this
change, and typed evidence can be added later without changing these fields.

## References

- `providers/core/resources/core.lr`: `vulnerability.exchange`,
  `finding.exchange`
- `providers-sdk/v1/upstream/fex/fex.proto`: the FEX types
