# ADR-202612120015: A finding keeps every reporter that reported it

## Status

Proposed. Amends the close rule of ADR-202611270713 (still Proposed) for findings
that more than one reporter reports, and states how findings stored before a
producer set a reporter, and uploads without a reporter, take part. Nothing changes
on the wire.

## Context

ADR-202611270713 adds `string reporter = 14` to `FindingsUploadRequest`. With
`import_started_at` set (a full pull), the platform closes by absence only the
findings **last reported under the same reporter**. A producer sends one reporter per
upload; a producer with two modes sends two uploads.

That rule stores one reporter per finding. It is enough when each finding belongs to
one mode. It is not enough when two modes report the same finding, which happens in a
producer whose modes detect overlapping things. Example: a scanner with a passive mode,
which reads third-party exposure data, and an active mode, which probes the target.
Both report the same CVE on the same asset and port. The producer merges them into one
`FindingDocument` (one id, one asset) carrying both modes' evidence, and uploads it
under each mode's reporter, as the contract allows.

Under the last-reporter rule the stored reporter is whichever of the two uploads the
platform ingested last. Then:

1. A later run runs only the passive mode, which still reports the CVE. The finding is
   now last reported under the passive reporter; the active mode's claim is gone.
2. The next passive-only run no longer reports it. Its full pull closes the finding,
   although the active mode, which reported it, has not looked since.

The finding reads as fixed when only one of the two modes that reported it looked
again. The producer cannot avoid this on its own: keeping the active mode's claim
across runs in which the active mode does not run needs state across runs, and the
platform holds that state, not the producer.

Two more cases need a rule once the platform keeps reporters per finding:

- **Findings stored before their producer sent a reporter.** They have no reporter.
  A close that only removes reporter entries never reaches them, so they would stay
  open for good; a close that treats them as anyone's would let the first mode that
  runs close another mode's findings, which is the defect this field exists to
  prevent.
- **Uploads without a reporter** from producer releases that predate the field, still
  running after the producer's newer releases send one.

## Decision

1. **The platform keeps, per open finding, the set of reporters that reported it,
   with the time each last did.** A finding is identified as today (scope, source,
   finding id, asset).
   - Ingest under reporter `R` adds `R` to the finding's set, or refreshes its time.
   - A full pull under `R` (`import_started_at` set, `reporter` non-empty) removes
     `R` from every open finding of the upload's scope and source, on the assets the
     upload covers and of the kinds `complete_kinds` lists, whose `R` entry predates
     `import_started_at`. A finding whose set becomes empty closes.
   - The reporter narrows which findings on the covered assets close; it never widens
     which assets a full pull covers. Coverage is the platform's rule, as before: the
     assets the upload's findings name, and the assets its `scanned_components`
     resolve to.
   - An upload without `import_started_at` closes nothing and removes nothing, as
     before.
2. **For a finding only one reporter ever reports, this is exactly the rule of
   ADR-202611270713.** Its set has one entry, which a full pull of that reporter
   removes, closing the finding. Producers that send one reporter per finding see no
   change.
3. **Findings stored before their producer set a reporter get their reporters
   before the rule takes effect, conservatively.** Before the platform applies §1 to
   a source in a scope, it gives every open finding of that source at least one
   reporter:
   - A producer registers, with its reporter values, a mapping from finding id
     patterns to the reporters that can produce a matching finding. A pattern may map
     to several reporters. A matching finding takes every reporter its pattern maps
     to.
   - A finding no pattern matches takes every reporter the producer registered for
     the source. It closes only once each of them has run a covering full pull
     without reporting it.
   - A producer whose findings of the source each belong to exactly one reporter may
     instead register a rule that derives that reporter from the finding, with a
     default reporter for findings the rule does not single out.

   A wrong close hides a true positive; a missed close leaves a finding open until
   the remaining reporters run. The rule therefore errs towards keeping a legacy
   finding open.
4. **When the rule takes effect.** The platform applies §1 per source and scope, and
   only once §3 has given every open finding of the source a reporter. Until then it
   closes as it did before the field, and a producer that splits one source into
   several reporters would have each full pull close the others' findings. So the
   platform tells the producer, on its upload path and outside this message, per
   source and finding kind, whether the set rule is in effect, and a producer sends
   one upload per reporter only where it is. The platform may apply the rule to one
   finding kind before the other.
5. **Uploads without a reporter, where the rule is in effect.**
   - Ingest records each finding under the source's default reporter, or under the
     reporters §3 derives for it.
   - A full pull speaks for the source's default reporter when the platform defines
     one. Otherwise it removes every reporter entry of the findings it would have
     closed before the field: it closes by absence whatever the finding's reporters,
     as a request without the field always did.
6. **Accepted values.** The platform still decides, per source, which values it
   accepts, and refuses an upload with any other value (ADR-202611270713 §2). It may
   accept either a fixed list or every value whose producer part names the producer
   registered for the source, so a producer can add a mode without a platform change
   first. Under §1 a value the platform accepts can only keep the uploader's own
   findings open; it cannot close a finding another reporter holds.
7. **Contract text.** The comment on `reporter` in
   `providers-sdk/v1/upstream/fex/fex.proto` and the "Completeness of a full pull"
   section of `providers-sdk/v1/upstream/fex/README.md` state the set rule instead of
   "last reported under the same reporter", and §5 and §6. The comment on
   `scanned_components` states that, with a reporter set, a producer names every
   component that reporter scanned, also in a request that carries findings, since
   one reporter's findings name only the assets where it found something. The field,
   its number, format and validation (`fex.ValidReporter`) are unchanged.

### Implementation

- `providers-sdk/v1/upstream/fex/fex.proto`: the `reporter` and `scanned_components`
  comments; `fex.pb.go` regenerated by `go generate` (the comments are carried into
  the generated code).
- `providers-sdk/v1/upstream/fex/README.md`: the close rule, an example with two
  reporters on one finding, the legacy rule and the uploads without a reporter.
- The platform's ingest stores the reporter set and applies §1, §3, §4 and §5, and
  exposes §4's signal. That is the platform's change; this repository only states
  the contract.

## Security implications

- **Threat model:** with one stored reporter, a producer that sends a wrong reporter
  can take over a finding and then close it with that reporter's full pull. With a
  set, a full pull removes only its own reporter, so it cannot close a finding another
  reporter still holds. The blast radius of a wrong reporter shrinks to the findings
  only that reporter holds.
- A producer can keep its own finding open longer by reporting it under more
  reporters. It can only do so for findings it uploads itself, in its own space, under
  values the platform accepts for its source. Accepting every mode of a registered
  producer (§6) widens the values, not what a value can do.
- **Legacy findings:** §3 never closes a finding stored before the field on the word
  of one reporter that may not produce it. A legacy finding with an incomplete
  mapping stays open until every reporter registered for the source has run.
- **Authentication and authorization:** unchanged. No RPC is added to this contract.
  §4's signal is read-only and says nothing about findings.
- **Data handling:** each finding stores a few short reporter identifiers and
  timestamps; no data from the scanned target.
- **Residual risk:** a full pull without a reporter, from a producer release that
  predates the field, still closes by absence whatever the finding's reporters
  where the source has no default reporter (§5). A space that runs old and new
  releases of one producer side by side sees findings a new release still reports
  close on an old release's run and reopen on the next new run.

## Performance implications

Each open finding stores a set instead of one string, in practice one to three
entries of at most 64 bytes plus a timestamp. A full pull checks membership of one
reporter per candidate finding instead of comparing one string. §3 adds a one-time
pass over a source's open findings per scope, and an unmapped finding stores one
entry per registered reporter until they run. This is a reading of the data shapes,
not a measurement; the platform should measure its ingest of a large full pull and
the §3 pass before and after.

## Consequences

### Positive

- A producer may merge one finding from several modes and upload it under each; the
  finding stays open until every mode that reported it has looked again without
  finding it.
- A wrong reporter can no longer close findings that other reporters hold.
- Findings stored before the field never close on the word of a mode that may not
  produce them.
- Single-reporter producers are unaffected.

### Negative

- The platform stores and evaluates a set per finding, which is more state and a
  more complex close rule to explain on the console ("open: still reported by …").
- A finding a mode reported once stays open while that mode never runs again. That is
  the intended outcome (nothing looked), but it needs a presentation such as "not
  assessed since" so it does not read as confirmed.
- A legacy finding that no pattern matches stays open until every reporter registered
  for the source has run. A producer that wants those findings to close sooner
  registers a more complete mapping.
- A producer that splits one source into several reporters must check §4's signal
  before every upload and keep the single-upload path for scopes where the rule is not
  yet in effect.

### Follow-up

- The platform implements §1, §3 to §6 and the signal of §4.
- A producer registers its reporter values and its id-pattern mapping (or its
  derivation rule and default reporter) for §3 before the platform applies the rule to
  its source.

## Alternatives considered

### Keep the last-reporter rule

Rejected: it closes a merged finding after a run in which only one of its reporters
looked (Context, steps 1 and 2).

### Composite reporters

The producer sends a merged finding under one reporter naming every mode that
reported it (`<tool>:passive-active`) and runs a full pull of it only when all those
modes ran. Rejected: when only one of those modes runs and still reports the finding,
the producer can name only that mode, so the stored reporter loses the other mode
exactly as in the Context. The number of values also grows with every combination of
modes, and the platform must accept each.

### The producer stops merging across modes

One finding per mode, each under its own reporter, so the last-reporter rule suffices.
Rejected as the contract's answer: the same weakness on the same asset would show as
one finding per mode, and the producer loses the merged proof it builds from both
modes' evidence. A producer may still choose this; the set rule does not forbid it.

### Infer the modes from the finding's evidence

The platform could read which modes reported a finding from its evidence instead of
from the uploads. Rejected: it cannot work for a full pull with no findings, which has
no evidence to read, and it ties the close rule to evidence formats that differ per
producer. ADR-202611270713 rejects inference as the contract for the same reason.

### An unmapped legacy finding closes on the first covering full pull

The first reporter-scoped full pull that covers a legacy finding's asset and does not
report it closes it, once; that is what a full pull did before the field. Rejected:
when a source has several reporters, the first one to run after the switch is
usually not the one that produced most legacy findings, so it closes the others'
findings on its covered assets in one run, the defect §1 exists to prevent. It is
safe only where a source has a single reporter, and there §3's derivation rule with a
default reporter gives the same result.

### Give legacy findings reporters lazily, on each reporter's first full pull

Each reporter adopts the legacy findings it reports on its first full pull. Rejected:
a finding no reporter reports again is adopted by none and, with a close that only
removes reporter entries, never closes. §3 assigns reporters once, before the rule
takes effect, so every open finding has an entry a full pull can remove.

### Accept only a fixed list of values per source

Rejected as the only option: a producer that adds a mode would have every upload of
the new mode refused, and its findings dropped, until the platform's list caught up.
§6 allows a fixed list where the platform wants one.
