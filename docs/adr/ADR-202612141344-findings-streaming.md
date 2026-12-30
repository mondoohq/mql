# ADR-202612141344: Finding streams from providers to the host

## Status

Proposed

## Context

[ADR-202612140021](ADR-202612140021-finding-exchange-resource.md) added the
core resource `finding.exchange`, with which a query states a finding. A host
application such as cnspec reads these resources from the query results and
writes them as `fex.FindingDocument` protobufs
(`providers-sdk/v1/upstream/fex/fex.proto`).

That route keeps every finding in the runtime as an MQL resource: the resource
cache holds the resource and the field cache holds each field answer, and
neither is evicted during a scan. A scan with cnspec retained about 4 KB per
finding and peaked at 3.5 GiB resident memory at 100,000 findings. Those two
numbers were measured with cnspec before this decision and were not
re-measured for this ADR. The route is fine for findings a query builds a few
at a time. It does not fit a provider that produces tens of thousands of
findings itself, such as a file scanner that runs YARA rules over a disk.

Such a provider does not need MQL to build its findings: it already has every
value. It needs a way to hand them to the host as it produces them, without
making each one a resource.

## Decision

Add finding streams: a provider opens a stream for one finding source, sends
batches of FEX documents to the host, and closes the stream. The stream runs
over the callback connection each provider connection already has, beside the
resource data path. The host hands every batch to a sink the host application
installs, and keeps one small entry per source and per stream, never anything
per finding.

### When to use which

- **State a finding with `finding.exchange`** when a query builds it from
  resource data, and there are few of them per asset (hundreds, a few
  thousand). MQL can filter, assert on and combine such findings, and a
  policy author sees what is produced.
- **Stream findings** when a provider produces them itself and there can be
  many (tens of thousands and more). MQL never sees a streamed finding, so a
  query cannot filter or assert on one. The resource that streams returns a
  small report instead: counts and completeness, not the findings (see below).

Both routes produce the same values: the id derivation (first 16 hex
characters of SHA-256 over ref, file path and file digest, joined by NUL), the
severity aliases (`info` and `informational` read as `none`) and the category
and severity vocabulary live in `providers-sdk/v1/upstream/fex/finding.go`.
`finding.exchange` calls these functions, and a provider that streams calls
them too (`fex.DeriveFindingID`, `fex.NormalizeFindingSeverity`,
`fex.FindingCategoryValue`, `fex.SeverityRatingValue`).

### Protocol

Three unary calls on the `ProviderCallback` service (`plugin.proto`):

| call | request | response |
|---|---|---|
| `OpenFindings` | `source`, `scope` | `stream_id`, `max_batch_docs`, `max_batch_bytes`, `max_doc_bytes` |
| `EmitFindings` | `stream_id`, `repeated mql.fex.v1.FindingDocument findings` | `accepted`, `rejected` |
| `CloseFindings` | `stream_id`, `complete`, `reason`, `map<string,uint64> stats` | empty |

`plugin.proto` imports `fex.proto` directly; the Go packages do not import
each other the other way round, so there is no cycle, and the generated
vtproto code marshals the FEX documents with their own vtproto methods.

`ConnectReq` gets `bool finding_streams`: the host implements the three calls
on the callback it hands to this connection. A provider does not call
`OpenFindings` when it is false. The flag says nothing about a sink: the host
answers `OpenFindings` with `FailedPrecondition` while no sink is installed
for the asset.

### Provider side

`plugin.Runtime.OpenFindings(source, scope string) (plugin.FindingStream,
error)` opens a stream. `FindingStream` has `Emit(doc)`, `Flush()`,
`Close(complete, reason)`, `AddStat(name, n)` and `Counts()`. `Emit` buffers
and sends a batch when it reaches the host's limits; `Close` flushes and then
closes, and is idempotent. A stream is not safe for concurrent use: one
goroutine emits, or each goroutine opens its own stream.

`OpenFindings` returns `plugin.ErrFindingsUnsupported` when the host did not
advertise streams, when the callback has no stream support (a test fake, an
older in-process callback), or when the host answers `Unimplemented` or
`FailedPrecondition`. A resource treats that error as "no stream" and says so
in its report. The SDK does not remember a `FailedPrecondition`: every
`OpenFindings` asks the host, so a sink the host installs after the provider
connected takes the next stream.

The capability is carried without touching provider code: the SDK's gRPC
server wraps the callback in `GRPCProviderCallbackClient` and gives it the
flag from `ConnectReq`, so every provider built against this SDK gets it.
The `ProviderCallback` Go interface is unchanged; stream support is the
separate interface `plugin.FindingsCallback`, which the runtime type-asserts.
Builtin providers get the host's callback object directly, which implements
`FindingsCallback`. Every provider, builtin or not, learns that no sink is
installed from the `FailedPrecondition` answer.

### Host side

`providers.Runtime` gets `SetFindingsSink(sink FindingsSink)` and
`FinishFindings() []FindingSourceVerdict`.

The state lives on the runtime, not on a provider connection: every callback
a runtime hands out (to the main provider, and to each peer it starts for a
cross-provider resource or field) points back at it, so one sink covers every
provider connected for the asset. Runtimes opened for other assets
(`NewRuntimeFrom`, asset resolution) do not inherit the sink.

The host sets `finding_streams` on every connect that runs queries: the
asset's main provider (`Runtime.Connect`, which discovery and asset
resolution go through), the peers a query starts for a cross-provider
resource or field, builtin and in-process providers. A reconnect after a
provider crash replays the stored connect request, flag included. Connects
that run no live query do not set it: mock connections and recordings
(`MockConnect`, replay of a recording, which has no streamed findings to
replay), the SBOM loader, and the probes IaC discovery runs to ask a provider
whether a folder is its own, which are disconnected as soon as they answer.

Whether a sink exists is decided when a stream is opened. A host installs the
sink at any time before the query that streams, typically after discovery
connected the asset's providers. A sink takes effect for the streams opened
after it is installed. Removing it fails the streams still open on their next
batch; replacing it sends their next batches to the new sink.

Concurrency: several streams may be open at once on one runtime, from
different resources and goroutines. The bookkeeping is guarded by a mutex that
is not held across the sink call. Sink calls are serialised per runtime by a
second mutex, so a sink needs no locking of its own; a SQLite writer takes one
writer at a time anyway. The cost is that two streams of one asset do not
write in parallel, which does not matter when the sink is the bottleneck.

### The host decides completeness

A consumer that sees a source complete may close the source's earlier findings
by their absence. Getting that wrong closes real findings, so the host, not the
provider, decides. A source is complete only if every stream opened for it was
closed with `complete=true`, no batch failed (sink error, batch over the
limits), no document was rejected and no further stream was refused. A stream
that was opened and never closed (the provider crashed, the scan was
cancelled) makes its source incomplete. The provider's `complete` is necessary, not sufficient: the
provider knows whether it finished, the host knows whether everything arrived.

Complete speaks only for what the streams covered. A finished scan of `/tmp`
says nothing about `/etc`, so the verdict lists the distinct `scope` of every
stream, and a consumer closes an earlier finding only if one of them covers it.
An empty scope means that the provider did not say what it covered, not that it
covered everything. A verdict lists at most 256 scopes of at most 4096 bytes; a
source with more is incomplete.

`FinishFindings` returns one verdict per source that had at least one stream,
with the scopes, the stream count, accepted and rejected counts and up to 16 reasons, and
resets the state. A source with no verdict was not observed by streaming.

### Limits

Defined once, in `providers-sdk/v1/plugin/findings.go`, handed out by the host
with every stream and enforced by it:

- 256 documents per batch,
- 1 MiB per batch, counted as the sum of the documents' encoded sizes,
- 64 KiB per document.

A batch over either batch limit is refused whole (`InvalidArgument`) and its
documents count as rejected. A document over the per-document limit is
rejected on its own. On the provider side, `Emit` refuses such a document
before sending it, returns `ErrFindingTooLarge`, and the stream then closes
incomplete whatever the provider passes to `Close`.

The batch limit stays far below what the transport takes: go-plugin's broker
starts the host's callback server with no message size option (read in
go-plugin's `GRPCBroker.AcceptAndServe`, not tested at the limit), so it
accepts gRPC's default of 4 MiB per message, while the provider's side of the
connection may send up to 2 GiB.

### Validation of documents

The host validates every document of a batch:

- it is a `FindingExchange` with a non-empty `id` and `ref`, or a
  `VulnerabilityExchange` with a non-empty `id` (its `ref` is optional in FEX);
- its source name equals the stream's source; an empty source name is set to
  the stream's source;
- it is within the per-document size limit;
- each FEX sub-finding meets the same rules for `id`, `ref` and source, and has
  no sub-findings of its own, which FEX does not support.

A document that fails is rejected and counted; it does not fail its batch.
The host clears the `mrn` of every document (and of FEX sub-findings): Mondoo
assigns MRNs, and a provider does not get to set the identity of what it
reports.

Text that is not valid UTF-8, such as a file name in Latin-1, gets the
replacement character U+FFFD. Protobuf refuses to encode such text, so one file
name would otherwise fail the upload of every finding beside it. An `id` is not
changed, since two ids could become one: a document whose `id` is not valid
UTF-8 is rejected.

### What a streaming resource returns

A resource that streams returns a report resource, not the findings: the
source, how many findings it emitted, how many the host accepted and rejected,
and whether it closed the stream complete. The report's completeness is the
provider's view; the host's verdict is the one a consumer acts on. MQL can
assert on the report (for example that a scan ran and found nothing), but it
cannot filter, count by severity or otherwise query streamed findings. A
policy that needs that keeps using `finding.exchange`.

No such resource is part of this change; the first one ships with the provider
that needs it.

### Declared sources

`plugin.Provider` gets `FindingSources []string`, serialised into the
provider's `<provider>.json` like every other config field. The host copies it
onto the running provider and refuses `OpenFindings` (`PermissionDenied`) for a
source the provider does not declare, and (`InvalidArgument`) for a source
name outside `[a-z0-9][a-z0-9._-]{0,63}`. A builtin provider's declaration is
read from its config. A stream belongs to the provider that opened it: an
`EmitFindings` or `CloseFindings` for another provider's stream id reads as
not found.

### Versions

- **New host, old provider.** The provider ignores `finding_streams` and never
  opens a stream. The host returns no verdict for the provider's sources.
- **Old host, new provider.** The host never sets `finding_streams`, so
  `OpenFindings` returns `ErrFindingsUnsupported` without calling the host,
  which does not implement the call. If a host advertised streams with a
  callback that cannot take them, its gRPC server answers `Unimplemented`,
  which the SDK reads the same way.
- **New host, new provider, no sink.** The flag is set and `OpenFindings`
  reaches the host, which answers `FailedPrecondition`; the SDK returns
  `ErrFindingsUnsupported`, the same result as with an old host. The cost is
  one refused call per stream a provider tries to open, which on a plain
  `mql` run is one per streaming resource evaluated.

## Security implications

A provider is untrusted relative to the host in the sense that it reads the
scanned system, and every value it streams is attacker-influenced on a
compromised asset, exactly as with `finding.exchange` (see ADR-202612140021).
This decision adds a write path from the provider into the host's sink, and
bounds it:

- A provider can write only for the sources it declares in its config, which
  ships with its release. It cannot write into another provider's source, or
  into another provider's stream.
- Sizes are bounded per document and per batch, and a batch is bounded in
  count, so a provider cannot make the host allocate without limit per call.
  The number of calls is not bounded: a provider can stream for as long as the
  scan runs, which is no different from a provider that returns large resource
  data.
- The host never trusts asset identity from a document: it clears `mrn`, and
  the sink attributes every document to the asset of the runtime it is
  installed on. `affects` describes the affected component (a file, a cloud
  resource) and is passed through as data.
- Reasons and stats from the provider are recorded for the host's logs and
  verdicts. They are provider text, not instructions.

## Performance implications

Measured on a 4-CPU Linux container, go1.27, `BenchmarkFindingStream` and
`BenchmarkFindingStreamSubprocess` in `providers/findings_test.go`, with a sink
that discards:

- over the real generated gRPC client and server on an in-memory connection:
  about 380,000 to 520,000 documents per second for small file findings;
- across a real process boundary (the provider running over go-plugin and
  building its documents itself): about 250,000 to 260,000 documents per
  second;
- heap retained after a closed stream: 4.7 to 8.9 MB after 10,000 findings
  and the same after 100,000, so nothing grows per finding; the delta is the
  transport's buffers.

The check for valid UTF-8 was added after these numbers. It encodes every
document once, which costs about 1.6 µs per document: on a loaded developer Mac
the in-memory benchmark went from about 420,000 to about 250,000 documents per
second.

What stays per runtime is one entry per stream and one per source. What stays
per finding depends on the sink alone. Streaming does not touch the resource
or field caches.

## Consequences

### Positive

- A provider can report any number of findings at bounded host memory.
- Findings reach the sink as they are produced, so a crash halfway keeps what
  arrived, and the verdict says the source is incomplete.
- The two routes produce the same ids and values.
- Mixed versions degrade to "no stream" in both directions.

### Negative

- MQL cannot see streamed findings; a policy cannot assert on them.
- A provider that tries to stream on a host without a sink pays one refused
  call per stream. Remembering the refusal per connection would save it, but
  would hide a sink installed after the first attempt, so the SDK asks every
  time.
- Streams are not recorded: a scan replayed from a recording has no streamed
  findings.
- Sink calls are serialised per runtime.

### Follow-up

- The first streaming provider and its report resource.
- cnspec installs a sink that writes into its scan file and folds the verdicts
  into its source completeness.

## Alternatives considered

### A gRPC stream instead of unary calls

A client-streaming `EmitFindings` would save a round trip per batch. It would
also need a long-lived stream through go-plugin's broker, its own flow control
and error recovery, and a way to tie a failure to the batch it belongs to.
With unary calls, `EmitFindings` returns after the sink took the batch, which
is the backpressure, and an error belongs to exactly one batch. At 256
documents per call the round trip is a small part of the cost.

### Each finding as a resource, with eviction

Evicting `finding.exchange` resources from the caches once read would make the
query route cheaper, but the caches serve every resource, and a resource that
can vanish breaks the guarantee that a value read once reads the same again in
the scan. It would also still pay for compiling, executing and serialising
each finding as MQL.

### Provider decides completeness

Trusting the provider's `complete` alone would let a crash between the last
batch and the close, or a sink failure the provider never learns of, close
real findings.

### `bytes` instead of typed documents in `EmitFindingsReq`

Carrying each document as marshalled bytes would avoid the import of
`fex.proto` into `plugin.proto`. The import causes no cycle and no build
problem, so the typed field stays: the host validates fields without a second
unmarshal step, and the wire size is the same.

## References

- `providers-sdk/v1/plugin/plugin.proto`: `ProviderCallback`, `ConnectReq`
- `providers-sdk/v1/plugin/findings.go`: provider side and limits
- `providers/findings.go`: host side
- `providers-sdk/v1/upstream/fex/finding.go`: shared identity and vocabulary
- [ADR-202612140021](ADR-202612140021-finding-exchange-resource.md):
  `finding.exchange`
