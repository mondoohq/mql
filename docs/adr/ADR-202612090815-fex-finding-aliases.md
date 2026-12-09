# ADR-202612090815: Aliases on FEX findings

## Status

Proposed

## Context

A `FindingExchange` has one identifier, `id`. A consumer that stores findings
over time uses it, together with the affected asset and the source, to decide
whether a finding in a new scan is one it already knows. When the id is the same,
the consumer updates the stored finding: `last_seen_at` moves forward and the
triage state stays. When the id differs, the consumer closes the stored finding as
remediated and opens a new one.

Scanners change how they name findings. A rule gets renamed, or a check moves from
a third-party engine to the scanner's own implementation and takes the scanner's
own identifier. The weakness on the asset did not change. With a single `id`, every
such rename shows up as a remediation followed by a new finding, and the triage
history is lost.

`VulnerabilityExchange` already has `aliases` (field 5), and `FoldAliases` uses
them to fold one vulnerability reported under several advisory ids.
`FindingExchange` has no counterpart.

## Decision

Add `repeated string aliases = 24` to `FindingExchange`.

- An alias is another identifier for the **same** finding: the same weakness, on the
  same component, from the same `source`. It is never a related or similar finding.
- `id` stays the canonical identifier. An alias must not equal `id`.
- Aliases are in the same namespace as `id` for that source. A scanner lists the ids
  it used before a rename. It may also list the id another engine of the same source
  reports for the same weakness.

`FindingIdentities(f)` returns `id` followed by the aliases, without empty values or
duplicates.

Consumer contract:

1. Match an incoming finding to a stored finding when they are on the same asset,
   from the same source, and their identity lists share a value.
2. On a match, the incoming `id` becomes the stored finding's canonical id. The stored
   finding keeps all its earlier identifiers as aliases, so a later scan that still
   uses an old id (for example, the other engine) also matches.
3. If an incoming finding matches more than one stored finding, the consumer merges
   them into one finding. That finding keeps the earliest `first_seen_at` and the
   triage state of the stored finding that has one. The others are closed as
   superseded, not as remediated. This happens when a scanner folds several old rules
   into one new check.

A consumer that ignores the field behaves as it does today: a renamed finding is a
remediation followed by a new finding.

## Consequences

- Rename continuity becomes a producer-side declaration. A producer cannot get it by
  keeping an id it would otherwise retire.
- The field is additive. Old readers skip it, and old producers send none.
- A wrong alias merges two different findings, and the merged finding takes over
  triage state that belonged to the other weakness. The definition is kept narrow
  ("same weakness, same component") to limit this. Producers should alias only where
  a mapping is one-to-one, or where several old rules fold into one new check.

## Alternatives considered

- **Keep the old id forever.** This avoids the problem only by never renaming. A check
  that the scanner implements itself would then carry another tool's identifier
  permanently. Two checks that both replace one old rule could not both keep it.
- **Put the aliases in `details.properties`.** Consumers would have to know a property
  key that no schema describes. Identity is part of the contract, as it already is
  for `VulnerabilityExchange.aliases`.
- **Map renames on the server only.** The server would need a table of every scanner's
  renames. The producer is the party that knows which of its checks replaced which,
  and it ships that knowledge with the finding.
