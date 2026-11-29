# ADR-202611290904: Extending providers receive the resource `__id`, and peer providers get callbacks

## Status

Proposed

## Context

ADR 042 lets one provider answer for another: a provider can `extend` a resource
another provider owns and add fields to it, and a provider can read a resource or
field of a peer through `CreateSharedResource` and `GetSharedData`. The runtime
reaches a provider it is not connected to through two lookups,
`lookupResourceProvider` and `lookupFieldProvider` (`providers/runtime.go`). Both
start the peer with `addProvider` and connect it with a clone of the asset. Two
things are missing on that path.

**1. A peer is connected without a callback.** Both lookups called
`Instance.Plugin.Connect(req, nil)`. On the plugin side the gRPC client starts a
callback server for every connection, `GRPCProviderCallbackServer{Impl: callback}`
(`providers-sdk/v1/plugin/grpc.go`), so a peer connected this way gets a callback
server whose implementation is nil. The peer's first `GetSharedData` or
`CreateSharedResource` arrives at that server, and its `GetData` calls
`m.Impl.GetData` on the nil interface: a nil-pointer dereference in the host
process. The main provider does not have this problem, because `Runtime.Connect`
passes `&providerCallbacks{runtime: r}`. A peer that only answers, and never asks,
does not reach the nil, which is every peer in use today; a peer that reads another
provider's data does.

**2. An extending provider never learns which instance it is on.** When a field of
a resource is defined by a provider other than the resource's owner, the runtime
first stores the instance with the extending provider, then asks it for the field
(`watchAndUpdateContext`, the `info.Provider != fieldInfo.Provider` branch). The
store sent the resource's name and id and no fields. The extending provider's
`StoreData` (`providers-sdk/v1/plugin/service.go`) builds the resource from those
fields through the generated create function, which sets `__id` only from a
`__id` field (or from an `id()` method, which an extension does not have). The
resource's `__id` was therefore always empty, with two effects:

- A field implementation reading its own `__id` gets `""` on every instance, so it
  cannot tell one instance from another.
- The generated `CreateResource` caches each resource under `<name>\x00<__id>`.
  With every `__id` empty, the second instance of the extended resource resolves to
  the first instance's object, so its fields are answered from the first.

Every extension in use today extends `asset`, a root with one instance per
connection, so neither effect shows. They show as soon as a provider extends a
resource with many instances per asset, such as one per IAM role or per bucket.

`cloneResource`, in the same file, already stores a resource with an explicit
`args["__id"]`, so generated resources accept the field on this path today.

## Decision

1. **Peers are connected with a callback into the runtime that started them.** Both
   lookups pass `r.peerCallbacks()`, which returns `&providerCallbacks{runtime: r}`,
   the same callback `Runtime.Connect` gives the main provider. A peer's call back
   resolves in that runtime exactly as the main provider's does.
2. **The extended instance is stored with its `__id`.** The store in the extension
   branch of `watchAndUpdateContext` sends
   `Fields: {"__id": llx.StringPrimitive(resourceID)}`. Nothing else of the extended
   resource is sent; a field the extending provider needs it reads through
   `GetSharedData`, which decision 1 makes possible.
3. **No protocol, schema or SDK change.** `StoreReq.Resources[].Fields` and the
   generated `<resource>.__id` setter already exist. No `.lr` file, flag or feature
   changes.

### Implementation

- `providers/runtime.go`: `peerCallbacks()`; the two `Connect` calls in
  `lookupResourceProvider` and `lookupFieldProvider`; the `__id` field in the
  extension store of `watchAndUpdateContext`.
- `providers/runtime_test.go`:
  - `TestRuntime_PeerProvidersAreConnectedWithCallbacks`, both lookup paths: the
    callback the peer is connected with serves a call without panicking and
    resolves to the runtime that started the peer.
  - `TestRuntime_WatchAndUpdate_ExtendingProviderReceivesResourceID`: two instances
    of an extended resource each reach the extending provider with their own `__id`.

  Each fails when its fix is reverted.

## Security implications

- **Threat model, extension `__id`:** the extending provider learns the identifier of
  the extended instance, for example an ARN. It is the id the runtime already uses
  as that instance's cache key, and it already reaches the extending provider as
  `ResourceData.Id` and as `DataReq.ResourceId` on every field read. The new field
  puts the same value where the provider's generated code reads it. No field value
  of the extended resource crosses the boundary.
- **Threat model, peer callbacks:** with a callback, a peer can do what the main
  provider can: create resources and read fields of any provider through the
  runtime, on the runtime's asset. This is a real widening for the peer. Before, a
  peer could not call back at all (it crashed the host instead). The trust boundary
  is the provider process, not the callback: every provider the runtime starts is
  already trusted with the asset and its connection configuration, including
  credentials, which `crossProviderAsset` clones into the peer's connect request.
  A peer that can read the asset's credentials gains no new reach by reading another
  provider's fields through the coordinator.
- **Authorization:** the cross-provider gate of ADR 042 is evaluated against the
  runtime's main provider (`declaresPeer(r.Provider.Instance, ...)`), not against the
  provider that made the call. A peer's call back is therefore checked against the
  main provider's declared dependencies, and on the field path that check is
  log-only until v15, as it is for the main provider. A peer's own `Requires` are not
  consulted for its calls back. Enforcing per-caller declarations would need the
  callback to carry the caller's identity; that is out of scope here and recorded as
  follow-up.
- **Data handling:** unchanged beyond the above; no new storage or transport.
- **Supply chain:** none, no new dependency.
- **Residual risk:** an extending provider whose code relied on an empty `__id`
  changes behaviour. grep found no such code in this repository; every extension
  here extends `asset`. A provider built with an SDK whose generated code lacks the
  `__id` setter would fail the store, since `StoreData` fails a request on a field it
  cannot set; `cloneResource` already sends `__id` to every provider, so such a
  provider would already fail on that path.

## Performance implications

- **Expected impact:** one extra string field in the store that precedes a field read
  answered by an extending provider, and one small struct per peer connection.
  Nothing per row, nothing on the main provider's path.
- **Evidence:** reasoned from the code path; not measured.
- **Scale assumptions:** independent of the number of instances: the cost is one id
  per dispatch to an extending provider.
- **Regression budget:** none consumed. A side effect lowers cost in the extending
  provider: distinct instances no longer share one cached object, so a field cached on
  one instance is no longer served for another.

## Consequences

### Positive

- A peer provider can call `GetSharedData` and `CreateSharedResource` without
  crashing the host.
- A provider can extend a resource with many instances per asset and tell the
  instances apart.

### Negative

- Peers gain the main provider's reach through the runtime, gated by the main
  provider's declarations rather than their own.
- The extending provider gets only `__id`; any other field of the extended resource
  costs it one `GetSharedData` call.

### Follow-up

- ADR 042: state what an extending provider receives (name, id and `__id`) and that
  peers are connected with callbacks.
- Consider carrying the caller's provider identity on callback requests, so the
  ADR 042 gate can check the caller's own `Requires`.

## Alternatives considered

### Connect peers with a callback that refuses every call

Keeps peers unable to read other providers, and turns the crash into an error.
Rejected: `GetSharedData` from a provider is the supported way for it to read a
peer's data (ADR 042), and an extending provider needs exactly that to read the
extended resource's fields. Refusing it keeps extensions limited to what they can
compute from the id alone.

### Send every resolved field of the extended resource

Saves the extending provider its peer calls. Rejected: what is resolved depends on
the query that ran before, so the extending provider would see a different set each
time, and more of the owner's data would cross the boundary than any field needs.

### Set `__id` from `ResourceData.Id` inside the SDK's `StoreData`

Same effect for providers built with a new SDK. Rejected as the only change: a
provider built with an older SDK would not get it, while sending the field from the
runtime works for every provider that has the generated setter. Not done in
addition here: with the runtime sending the field, an SDK default would state the
same rule in a second place. It stays possible later as defence in depth, for a host
that predates this change.

### Have extending providers declare their own root resources

Works today without a runtime change. Rejected: queries would have to join on
identifiers instead of starting from the resource they are about, and each such
provider would open a second connection per asset.
