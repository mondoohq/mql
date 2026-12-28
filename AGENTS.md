# AGENTS.md for mql

Rules for working in mql. Procedures live in the skills (§1.5), reference material in [DEVELOPMENT.md](DEVELOPMENT.md), subtree rules in scoped files like `llx/AGENTS.md`.

## 1. Project

**mql** (formerly cnquery) queries 1,300+ resources across AWS/Azure/GCP, Kubernetes, containers, OS internals and APIs using MQL (Mondoo Query Language). It defines resources, implements MQL, gathers data.

**cnspec** sits on top: policy assertions, vuln checks, scanning, SBOM.

Resource work (fields, new assets) happens in mql only.

## 1.5 Skills

Skills carry the procedures and the traps. This file carries the rules. Invoke the matching skill; don't rebuild its steps.

| skill | use when |
|---|---|
| `new-resource` | adding/changing a resource or field in an existing provider, or a resource returns null/empty and the schema is the suspect. `references/implementation-patterns.md` has the Go patterns (`CreateResource`/`NewResource`, `Internal` structs, lazy loading, discovery filters, pagination, AWS region fan-out and EC2 filters, Azure resource IDs and pagers). |
| `new-provider` | provider doesn't exist yet (hands off to `new-resource`) |
| `provider-verification` | proving a PR or commit range against provisioned cloud infra |
| `provider-bug-review` | auditing a shipped provider by reading code: nil handling, pagination, `__id` collisions |
| `provider-api-call-dedup` | scan is slow, times out, or trips rate limits |
| `provider-release` | bumping provider versions, preparing a release |
| `update-provider-deps` | upgrading vendored SDKs, finding what the new version unlocks |
| `staged-discovery` | adding staged/phased discovery |
| `check-querypack-deprecations` | checking `content/` query packs for deprecated resources or fields |
| `update-mac-model-names` | Apple shipped new Macs, or `macos.hardware.fullDisplayName` returns a bare identifier |

## 2. Resource development

`.lr` schema (`providers/aws/resources/aws.lr`) → `mqlr` codegen → Go implementation. **Procedure: the `new-resource` skill.** Rules it assumes:

### Step 1: `.lr` doc-comments

Every top-level resource (anything queried directly, including singular records like `aws.ec2.instance` and roots like `aws`) needs, directly above `resource {`:

1. **Title.** One-line noun phrase. No leading article, no trailing verbs ("static analysis"). Max 150 runes (`lrcore.MaxTitleLength`, enforced). Can't start with "deprecated" (enforced), use `@maturity("deprecated")`.
2. **One empty `//` line.**
3. **Description.** What's queryable: fields, sub-resources, derived predicates, the audits enabled. Start with the noun, not a verb (never `Examine`/`Iterate`/`Use`). If the resource is keyed by a field, name it as the selection key with an example. Can't start with "Deprecated." or "Deprecated:" (enforced); only `Deprecated in favor of ...` and `Deprecated, please use ...` pass.

```
// Section of the Arista EOS running-config
//
// A single named section of the running-config. The `name` field selects the
// section as it appears in the running-config, for example
// `arista.eos.runningConfig.section(name: "interface Ethernet1")`.
arista.eos.runningConfig.section { ... }
```

**Shape, enforced for resources and fields:** either one line (title only), or title + blank `//` + description. Two contiguous comment lines with no blank `//` fail at parse time (`lrcore/lr.go: validateDocCommentStructure`). The parser is positional: line 1 is `title`, the rest is `desc`. A title over 150 runes means part of it belongs in the description.

```
// Budget type
//
// One of COST, USAGE, RI_UTILIZATION, RI_COVERAGE, SAVINGS_PLANS_UTILIZATION, or SAVINGS_PLANS_COVERAGE.
budgetType string
```

`.lr` prose rules:

- No em dashes. Period, comma, parens or colon.
- Bare field names (`serviceAccount`), never `serviceAccount()`.
- No parent-navigation hints ("read from the parent device as ...").
- No jargon ("Singleton"), no mechanism ("typed reference", "lazy-loaded", "fetched on-demand", "phase 1/phase 2"), no cross-cloud analogies ("the Azure equivalent of AWS Macie"). Per-discriminator dict shape lists are schema, keep those.
- Cross-reference a sibling only when useful (raw view → typed view).
- Private resources and row types (`*.entry`): one line is enough.
- Check SDK/API docs before listing enum values; the set may not be closed.

### Step 1.5: Typed-reference gate (before codegen)

A raw ID/URL string where an accessor belonged is the most expensive fix later: `projectId string` → `project() openstack.project` is breaking. For every new field: does the value identify another modeled resource? Then it's an accessor.

| You wrote (stop) | Ship instead |
|---|---|
| `projectId string` / `userId string` | `project() <provider>.project` / `user() <provider>.user` |
| `vpcId string` / `subnetIds []string` | `vpc() aws.vpc` / `subnets() []…subnet` |
| `roleArn string` | `iamRole() aws.iam.role` (not `role`, ambiguous) |
| `networkUrl string` (GCP self-link) | `network() …network` (same for `subnetworkUrl`, `routerUrl`, `sslPolicyUrl`, `securityPolicyUrl`, `interconnectUrl`, `vpnGatewayUrl`) |

- Raw string only for the resource's own `id`, or an opaque scalar naming no modeled resource (hash, discriminator, free-form `name`). Unsure → accessor: stash the raw value in a `cache*` field on `Internal`, resolve with `NewResource`.
- Name accessors with a domain word, **never a `Ref`/`Refs`/`Typed` suffix**. If a raw field holds the clean name, pick a word saying what the reference is (`managedSecurityGroup()` beside a `loadBalancerSecurityGroup` dict). Shipped `*Ref` accessors stay for compatibility, they aren't precedent.
- Deprecate the raw `*Id`/`*Arn` field once an accessor carries the same value (`@maturity("deprecated")`). Keep it only if it's a token list the accessor can't round-trip.
- Model both directions when both are useful; the reverse edge often carries the audit (`deployKey.sites` finds a key no site uses).
- Resolve references through a cached list, not per-item lookups: `NewResource` runs the target's `init` before the cache, so a parent per child turns one list call into N. Scan the already-fetched parent collection.

No linter catches this.

### Step 2: Codegen

Regenerate after every `.lr` change:

```bash
make providers/mqlr   # once, if ./mqlr is missing
./mqlr generate providers/aws/resources/aws.lr --dist providers/aws/resources
make mql/generate     # everything (slow)
```

- Two naming traps look like Go bugs. A resource named `<parent>.<field>` queried by its dotted path is an empty husk (`cannot convert primitive with NO type information`). A list field whose path equals its element resource type compiles as a single resource (`is not a list type`; use a plural field over a singular element resource). `new-resource` indexes both by symptom.
- A new `Internal` struct needs a second `mqlr generate`; after removing one the stale embed lingers until you regenerate (`undefined: mql<Name>Internal`).
- Never hand-edit generated `.lr.go` files.

**Before pushing, check generated files the way CI does.** The `Generated Code Test` job runs `SKIP_COMPILE=yes make providers/build/<p>` for each changed provider and fails on any diff. That one target runs codegen, rewrites `.lr.versions`, `*.resources.json` and `dist/<p>.json`, and for aws, gcp and azure extracts `*.permissions.json`, without building the provider binary (seconds, not minutes). `./mqlr generate` alone never extracts permissions, so the API calls in a new `.go` file stay out of the manifest and CI fails on it. Run it last, after the final Go edit:

```bash
SKIP_COMPILE=yes make providers/build/<p>
git status --porcelain providers/<p>    # anything listed here belongs in the commit
```

**Schema-change report (ADR 040 part 5).** Codegen diffs the committed `*.resources.json` and logs each delta additive or breaking (type changed, resource/field/alias removed, became private or mandatory, list type changed, init signature moved). `WARN breaking schema change` isn't "fix your code", it means choose: deprecate-and-add instead of mutating (§5), or a migration lens once phase 2 lands. Say which in the PR. `--fail-on-breaking` gates it (off by default). Fires once, since generation writes the new schema and a second run compares new against new. Git holds the baseline: if you missed the warning, revert the generated files and regenerate.

### Step 3: Implementation

Patterns and samples: `.agents/skills/new-resource/references/implementation-patterns.md`. Rules:

- `CreateResource` for listing APIs (set `__id`); `NewResource` for references resolved on demand via `init`. Only `NewResource` runs `init`, so an `__id` computed there stays empty under `CreateResource` and parameterized resources collide in the cache.
- Read the target's `init` before writing an accessor. Arg keys aren't uniform (`initAwsEc2Instance` takes `arn` only, `initAwsVpc` takes `arn` or `id`). Wrong key errors, and most accessors log-and-continue, so it surfaces as a silently empty list. Verify against real data.
- A singular resource accessor returning `nil, nil` must first set `a.Field.State = plugin.StateIsSet | plugin.StateIsNull`, or the runtime doesn't know the field resolved and may panic or re-fetch. Every path counts: empty ID, nil response, unset optional. A refused call is not one of them, it returns an error (next bullets). Slices, maps, scalars unaffected.
- Never let a singular resource's `init` fall through to `return args, nil, nil` on a failed lookup. That builds a blank resource with unset fields, surfacing as `llx: encountered a primitive with no type information, coercing to null` with no attribution. Return a not-found error (`fmt.Errorf("aws.apigatewayv2.api with arn %q not found", wantArn)`). `return args, nil, nil` is only the args-already-complete fast path (`if len(args) > 2`).
- Never hardcode empty/default values for fields the list API doesn't return. Declare them computed (`description() string`), fetch the detail API on demand, cache on `Internal` (double-check locking; one fetch can feed several fields).
- Never use `os/exec`. Go through the `command` resource so execution works over local, SSH and container connections (`providers/os/resources/lsblk.go`).
- Resolve discovered assets by ARN, never asset name (that's a display name). Inject `getAssetIdentifier(runtime)` only when non-empty, since an empty `args["arn"]` defeats the init's nil guard. Exception: name-driven APIs like IAM `GetUser`, where discovery sets the asset name to the resource name; use `getAssetName(runtime)`.
- Always paginate when the API supports it: the SDK's `New*Paginator`/`NewList*Pager` when one exists, otherwise loop on the marker/token until nil.
- `convert.SliceStrPtrToStr` and `convert.SliceStrPtrToInterface` panic on nil elements. Write a nil-safe loop if the SDK slice can hold nil pointers.
- A refusal is an error, never a null (ADR 046 §3). The provider's classifiers (`Is400AccessDeniedError`, `isServiceDisabled`, `isAzureAccessDenied`, ...) decide the kind; a true answer wraps the SDK error instead of returning `nil, nil`: `return nil, llx.Forbidden(err, llx.WithPermissions("ec2:DescribeInstances"))`. The kinds: `Unauthenticated` (401), `Forbidden` (403, includes a missing `sudo`), `NotFound` (could not answer because what it had to read is missing), `NotApplicable` (API not enabled, not in this plan or region), `Gone` (retired API), `TooManyRequests` (with `llx.WithRetryAfter`), `Unavailable` (503, connection refused, DNS failure; a 500, 502, 504 or timeout stays unclassified, it gives the user nothing to do), `MalformedData` (the target's answer doesn't parse). Classify by what the target said, not the status alone (GCP's 403 "API not enabled" is `NotApplicable`), and leave the rest to the SDK mapping: `plugin.ClassifyHTTPStatus` or `plugin.ClassifyGRPC`, not an own table of status codes. Pick the narrowest kind that is true; unsure means unclassified, return the error as is. A wrong kind is worse than none.
- Through v14 that change is opt-in for providers that shipped in v13 (ADR 046 §9); a newer provider returns the error always. A call site that returned a null or an empty value for a refusal in v13 keeps it behind the flag, before the classified return: `if !plugin.StructuredErrors() && Is400AccessDeniedError(err) { return []any{}, nil }`. Never read the features yourself, the SDK sets the flag on Connect. v15 deletes these branches.
- Name the permission at the call site when you know it. When you don't, the cloud's classifier falls back to the provider's `*.permissions.json` through `plugin.PermissionIndex`: `LookupCaller(1, operation)` gives the calling file's permissions, narrowed to the operation the error names.
- `llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, "")` only when every later call on the asset fails the same way (a 401, an expired credential). The runtime then stops calling the provider for that connection and answers every remaining field with this error, so a wrong `ASSET` scope wipes out the whole asset's data.
- A genuine absence stays a null. `NotFound` is for "could not answer", never for "the answer is nothing".
- Exception: a refusal inside a per-region (or per-project, per-subscription) loop is a partial result (ADR 046 §8), not a field error. Keep the other partitions' data. `llx.Partial` exists, but loops convert only in ADR 046 step 11, once mql and cnspec show the gaps; until then log and skip the denied partition as today, and never fail the whole list for it.

### Step 3.5: Discovery-filter gate

A resource that becomes a discovery target must have its **lister** consult `conn.Filters`. The `case Discovery<Thing>:` branch in `discovery.go` and the filters are two separate edits, and the second gets forgotten: the service then accepts `--filters tag:...` and silently ignores it. Filter in `get<Thing>`, never in `discovery.go`, so MQL queries and discovery agree.

- Gate the tag lookup on `conn.Filters.General.HasTags()` to keep it lazy; skip on `IsFilteredOutByTags(tags)`.
- No batch tags endpoint → `fetchTagsConcurrently` in `aws.go`. Seed fetched tags onto the resource only for a tag set you actually read, comma-ok on the result map.
- Region filters need nothing (`conn.Regions()` applies them). Use service-specific filter structs where they exist (`conn.Filters.Ecr`, `conn.Filters.S3`).

The bug is an absence, so grep for it:

```bash
grep -rL "conn\.Filters" providers/<provider>/resources/*.go | grep -v _test
grep -n "case Discovery" providers/<provider>/resources/discovery.go
```

### Step 3.6: Pure-Go unit tests

Every PR ships unit tests for the pure Go logic it adds: anything that computes, parses or decodes, where a bug compiles and returns a confident wrong answer.

- struct-tag decoding of every API record (a mistyped tag yields a zero value, so `blockPublicConnections` reads `false` on a project that blocks them)
- optional values (absent pointer reads safely, absent timestamp is null, not year 1)
- derived predicates, including empty and absent cases
- pagination walks and their stuck-cursor guards (`httptest`)
- error classifiers (`IsForbidden` must not match a transport error)
- parsers and helpers

Skip functions whose whole body is one SDK call plus a `CreateResource`. Decode tests in `resources/decode_test.go`, client tests in `connection/client_test.go`, following `providers/vercel`. Run `go test ./...` inside `providers/<name>/`.

**Where tests go.** A test lives in the `_test.go` file named after the source file it exercises: `jenkins.go` → `jenkins_test.go`, `mycnf/flavor.go` → `mycnf/flavor_test.go`. Create that file if it doesn't exist yet. Never add a test file named after the fix, the bug or the scenario (`plugin_package_ids_test.go`, `refusal_test.go`, `*_longline_test.go`, `suse_docroot_test.go`); a fix to an existing function adds cases to that function's test file. Reuse the package's existing test helpers (`memFSRuntime` in `providers/os/resources/pkg_test.go`) instead of declaring a near copy. Exceptions: `*_integration_test.go` files behind a build tag, and fixtures under `testdata/`.

### Step 3.7: A test that cannot fail is worse than no test

Name the implementation edit that would make the test fail. Can't? Delete it.

| Cannot fail | Why it proves nothing |
|---|---|
| `assert.NotEmpty(t, res)` alone after `x.TestQuery(...)` | Non-empty for any query that compiles; asserts only that MQL parsed |
| `assert.GreaterOrEqual(t, len(x), 0)`, `assert.NotNil` on an always-returned slice | No failing input exists |
| `assert.NoError` on a field a stronger sibling already reads by value | The sibling fails first and says more |
| Expected value read from the same `const`/`var`/map the implementation reads | Both sides move together (an enum constant as the expectation is fine) |
| Asserting on a struct the test just built, or round-tripping twice | Agrees with itself by construction |
| Fixture generated by running the code and pasting the output | Pins current bugs, fails on every legitimate improvement |

Not weak, keep them: `assert.True/False` on a derived predicate, `assert.Error` on malformed input, `assert.Empty/Nil` on the absent case ("null, not zero" breaks often), `assert.Contains` on a discovery list verified against real images (keep the comment saying where each entry came from).

Delete bad tests you find in files you edit and name them in the PR. Never delete a test just because it fails.

**Say where each case's data comes from.** When the change was verified against a real target, build the main cases from what you measured there and label every case, so a reader can tell a fact about real hosts from an edge case someone imagined:

- `// Measured: <target, version or build, date>`. The values are copied from the target: registry dumps, version strings, API responses. Read them with a tool that doesn't go through the code under test (the vendor's CLI, PowerShell, an existing parser), and set the expected value to what the live scan on that target returned.
- `// Synthetic: <behaviour it covers>; no target showed this.` These are edge cases (malformed input, absent keys, another architecture). Keep them; they cover what no host showed you.

Capture the raw values before you tear the target down. A fixture is still synthesized, for example a PE image built from the measured version resource, and that's fine as long as a comment says so. Measured data catches what invented data hides: on every real Windows host the PE fixed file version equals the `ProductVersion` string, so only a synthetic case can tell the two apart, and only real hosts showed that `clr.dll`'s fixed product version is a constant `4.0.30319.0`.

### Step 3.8: Platform catalog gate

A platform is the whole description of an asset, not only its name. It has four parts: the name, the family, the kind and the runtime. In MQL, `asset.platform`, `asset.family`, `asset.kind` and `asset.runtime` read these parts.

Each provider has a catalog of the platforms that it can set on an asset: `Platforms` in `config/config.go`, usually `connection.Platforms` in `connection/platforms.go`. The build writes the catalog into the provider's JSON file (`<provider>.json`), and each provider release ships that file. **The catalog is written by hand.** Nothing derives it from the code that sets `asset.Platform`. You keep it current.

Why this matters: `cnspec policy lint` reads the catalog of the installed providers. It takes the names and the families of the catalog as the only values of `asset.platform` and `asset.family`, and fails a policy filter that uses another value. A platform or a family that the code sets and the catalog does not have makes the lint reject a correct filter.

Work on a new provider or a new asset includes the catalog. Add or change an entry in the same commit when you do one of these:

- You add a provider. Its catalog has one entry for each platform that the provider can set.
- You add a discovery target, a connection type or a detection path that gives an asset a platform or a family that the catalog does not have.
- You change the family, kind or runtime of a platform.
- You add a family to an asset in code, after the catalog entry is applied. The catalog must declare that family too.

Rules:

- Set the platform of an asset from its catalog entry: `PlatformByName("<name>").Apply(p)`. Do not write the name, family, kind and runtime inline. An inline platform is the usual cause of a missing entry.
- **To rename a platform, add the new entry and keep the old entry.** An old entry does no harm. Policies that name the old platform still pass the lint, and an asset from an older provider version still has the old name. Example: if `k8s-cluster` becomes `kubernetes`, the catalog has both entries.
- Do not remove an entry because the code no longer sets it. Remove it only when no supported provider version sets that platform and no policy names it.
- After the edit, run `SKIP_COMPILE=yes make providers/build/<p>` and check that the provider still builds its config.

The bug is an absence, so look for it. Each platform that the first two commands print must come from a catalog entry. Each line that the third command prints sets a part outside the catalog:

```bash
grep -rn "inventory.Platform{" providers/<provider> --include='*.go' | grep -v _test
grep -rn "PlatformByName(" providers/<provider> --include='*.go' | grep -v _test
grep -rnE "\.(Kind|Runtime|Family) = " providers/<provider> --include='*.go' | grep -v _test
```

### Step 4: Verification

Unit tests complement interactive verification, they don't replace it. After each provider change:

```bash
make providers/build/<provider> && make providers/install/<provider>
mql run <provider> -c "<query from the ticket>"
```

`make mql/install` once, or when mql core changes. `go run apps/mql/mql.go` only if you're also modifying core. To test a build without clobbering the installed provider, or to A/B against `main`, use the `PROVIDERS_PATH` recipe in `new-resource`. Against real cloud infra: `provider-verification`.

## 3. Build, test, debug

`make prep/tools` once (protolint, mockgen, gotestsum, golangci-lint, copywrite). Then:

```bash
make mql/install                                              # build + install the mql binary
make providers/build/<p> && make providers/install/<p>        # rebuild one provider
make test/go/plain                                            # unit tests (excludes providers)
make test/lint                                                # lint
make precheck                                                 # before every push: static CI checks on your changes, no tests
```

The rest is in [DEVELOPMENT.md](DEVELOPMENT.md): full build matrix, `test/generate` mocks, integration and race targets, builtin-provider debugging with Delve on a remote VM, Go workspaces for cnspec, Prometheus metrics. Version bumps: `provider-release`.

- GitHub MCP for tickets/PRs, Notion MCP for internal docs.
- AWS/Azure CLIs are usually authenticated; if not, stop and ask.
- Run the MQL queries in a ticket during development, again during verification.
- Windows-only code (`*_windows.go`, `//go:build windows`) doesn't compile on macOS or Linux, so a local build or lint never sees it, and the first check is Windows Tests in CI (`pr-test-windows.yml`, for `providers/os`, `providers-sdk/v1/plugin` and `utils/sysproxy`). After touching such a file, run that workflow's vet step on the package (after `make test/generate` once): `GOOS=windows GOARCH=amd64 go vet -structtag -lostcancel -unsafeptr ./providers/os/<path>/...`. It catches compile errors and `possible misuse of unsafe.Pointer`; the Windows tests themselves still run only in CI.
- Read `providers/<name>/README.md` for auth and usage before working on a provider.
- Unit tests can use the mock providers in `providers-sdk/v1/testutils` and the recording/replay system.
- To step through a provider, make it builtin (DEVELOPMENT.md → Debug providers) and attach a debugger instead of printing to stdout.
- Two lint configs. `.golangci.yaml` (depguard, gofmt) runs in Code Test; `.github/.golangci.yaml` (errcheck, govet, ineffassign, staticcheck, unused) runs in **Extended Linting**, which reports only issues new since the PR base. When Extended Linting fails, reproduce it on the packages you changed and fix every finding in one push, not just the annotated one. Name packages (`/...`), never single files: file scope hides staticcheck findings.
  ```bash
  make test/generate    # once, for the mocks
  golangci-lint run --config=.github/.golangci.yaml --new-from-rev=origin/main ./providers/<p>/resources/...
  ```
  Findings in files your PR never touched usually mean `main` is broken or the diff passed 300 files (then the action lints everything). Check `main` before changing your PR.

## 4. Architecture (what provider work touches)

Providers are gRPC plugins (hashicorp/go-plugin), each its own Go module, spawned by `providers.Coordinator`; the core provider (`asset`, `time`, `regex`) is always builtin. MQL text → `mqlc` → `llx` bytecode → executor calls `provider.GetData(connection, resource, field, args)` → `llx.RawData`, cached per resource field. Component map and codegen chain: DEVELOPMENT.md → Architecture overview. `llx/` builtin rules: `llx/AGENTS.md`.

**Caching and `__id`.** Cache key is `resourceName + "\x00" + __id`, checked before fetching. `__id` must be unique and stable (ARN, UUID, composite key). Empty or duplicated ids break caching: `CreateResource` returns the cached first instance for a repeated id, so the second declaration silently reports the first one's values.

Hide synthetic `__id` values, don't expose them as `id` fields. When a sub-resource's key is purely internal (`<parentId>/confidentialCompute`), don't declare `id string` in the `.lr`; pass the key via the magic `"__id"` argument to `CreateResource` and omit the `id()` Go method. A public `id string` is for ids someone might write `.where(id == "...")` against (an ARN, a GCP resource name). A sibling exposing such an `id` is a pre-existing deviation, not precedent (`gcp.project.binaryAuthorizationControl.policy`).

**Error kinds (ADR 046).** A classified failure is an `*llx.Error`; read it with `llx.KindOf(err)` or `errors.Is(err, llx.ErrForbidden)`, never by matching the message. It crosses the process boundary as `ErrorDetail` on `DataRes` and `llx.Result`. Rebuilding an error from a wire message goes through `llx.ErrorFromDetail`; a bare `errors.New(res.Error)` drops the kind.

**Null semantics.** A null operand of `&&` or `||` is falsy (ADR 040 part 4): `null && anything` is `false`, `null || x` is `x`, `null == null` is `true`. An init-miss stub whose booleans stay `StateIsNull` now fails a `{ a && b }` assertion. Explicit `false` is still better: it states a measured fact where null says nothing was read.

## 5. Schema and code conventions

- Copyright header on every `.go`, `.lr`, `.proto`, enforced by `copywrite`. First year fixed at 2024, second is the current year:
  ```
  // Copyright Mondoo, Inc. 2024, <current year>
  // SPDX-License-Identifier: BUSL-1.1
  ```
- `.lr.versions`: every resource and field has an entry, at the next patch version after the provider's `Version` in `providers/<name>/config/config.go` (at `13.1.1`, new fields are `13.1.2`). Don't copy the highest version in the file, it may predate a major bump. Exception: a new unreleased provider puts every entry at its initial `Version`. Removing a field doesn't remove its entry, delete the line by hand. Don't bump `Version` in a feature PR, the release flow does that.
- Never change a shipped field's type. Deprecate the old one, add a new one; decline review-bot suggestions to mutate in place.
- Deprecate with `@maturity("deprecated")`: title stays a plain noun phrase, description leads with `Deprecated in favor of ...` or `Deprecated, please use ...`, `.lr.versions` entry stays at its original version. `@maturity("preview")` marks fields whose shape may still change.
- `@replaced_by("<full schema path>")` when there's a single destination. It's a pointer, not a transform: the old name keeps resolving, and anything that restructures a value or calls an API is a Go lens (ADR 040). Generation fails if the target doesn't exist or isn't reachable from an asset root. Annotation order: `@defaults`, `@context`, `@maturity`, `@replaced_by`, `@global`, `@root`.
  ```
  // Hostname for this OS
  //
  // Deprecated in favor of os.base.hostname, reachable as `_.hostname`.
  hostname() @maturity("deprecated") @replaced_by("os.base.hostname") string
  ```
- Sub-resource only with a clear natural id (ARN, name-with-region; synthetic `<parentArn>/leaf` doesn't count), or to hold typed references to other modeled resources. Otherwise flatten scalars onto the parent with a prefix (`linuxMaxSwap int`, `fargatePlatformVersion string`), `map[string]string` for name/value lists (`environmentVariables`, `resourceRequirements["GPU"]`), `[]dict` for small heterogeneous structs where no field warrants its own audit query. A sub-resource costs a struct, `__id` stability, serialization, tests, and a versions entry per field.
- **Field naming.** The convention decides a field's shape; the product (and its Terraform provider) decides the nouns. A user who knows one provider finds the same concept under the same shape in every other one.
  - Times are `time` and end in `At` (`createdAt`, `updatedAt`, `expiresAt`, `lastUsedAt`, `lastLoginAt`), even when the API says `created`, `expiry`, `expired_at` or `last_login`. Certificate validity is `notBefore` and `notAfter`.
  - Durations and sizes name their unit, in the API's own unit: `timeoutSeconds`, `sessionTimeoutMinutes`, `retentionDays`, `sizeBytes`, `sizeGb`.
  - Booleans read as predicates: `…Enabled` for a setting (never a command verb like `enableSmtp`), `active` for a principal, credential or webhook, bare adjectives such as `archived` and `locked`. `isDefault` is the one `is…` name, since a bare `default` reads as a noun. Members have `twoFactorEnabled`, organizations `twoFactorRequired`; SSO is `ssoEnabled` (configured) and `ssoRequired` (enforced).
  - No abbreviations, and acronyms are camel-cased: `organization`, not `org`; `allowedIps`, not `allowedIPs`.
  - A resource's own fields are `id`, `name`, `state`, `type`, not `<resource>Name`.
  - Groups and teams list people as `members()`. A creator is a typed `createdBy()`, with a raw `createdByName` beside it only for creators that can't be resolved. A log entry's actor is a typed `actor()`.
  - Counts are `<noun>Count` (`memberCount`).
  - A list and its element share the noun: `auditLog()` returns `<provider>.auditLogEntry`, `phoneNumbers()` returns `<provider>.phoneNumber`.
  - Outbound URLs (webhooks, callbacks, log drains) are exposed as `urlHost` and `urlScheme`, never as the full URL: users embed credentials in them.
- `isPublic()` means "reachable from the internet" on ~20 resources. Don't reuse it for another kind of open (an unrestricted policy); use `hasWildcardPolicy()` or similar.
- Match SDK types faithfully: `*bool` → `bool` via `llx.BoolDataPtr()`, two-state enums → `bool`, `*type` intermediates with `llx.*DataPtr` to preserve nil. Follow how the resource's existing fields handle pointers.
- Skip deprecated SDK fields and methods (`// Deprecated:`); they return empty on modern instances because the data moved. Comment if you must keep one.
- Always commit `*.permissions.json` when `make providers/build/<provider>` changes it. A new AWS client's permissions only land if the client is mapped in `awsConnectionMethodToService` (plus `awsServiceNameOverrides` when the IAM prefix differs from the SDK package); for GCP, a `Get<Resource>` gRPC method needs a `gcpPermissionOverrides` entry for the plural form. Miss either and the perms silently drop.
- **The derived string can be wrong while everything builds.** The generator maps SDK names onto IAM names heuristically, and the two disagree often enough (a missing parent path such as `Microsoft.Kusto/databases/read` for `Microsoft.Kusto/Clusters/Databases/read`, a renamed prefix such as `vpclattice:` for `vpc-lattice:`, a lower-cased GCP permission). `make providers/permissions/check` checks that every manifest entry can be used to build a role, in two halves that CI runs on every manifest change (`.github/workflows/permissions-check.yaml`): `check/catalog` asks each cloud's own permission list; `check/live` (`scripts/test-iam-permissions.sh`) then has each cloud accept the whole manifest itself, IAM Access Analyzer for AWS and a custom role created and deleted on GCP (project level only; the org-level list is checked against the catalog, since creating an org role would need `iam.roles.update` over every custom role of the organization) and Azure. Fix a finding with an override in `permissions.go` and regenerate — never by editing the manifest. A permission the cloud does not know yet (a new API whose action AWS has not published, an Azure operation no provider registers) is not guessed: the generator emits nothing for it, with the reason next to the override, until the cloud publishes it. AWS uses the Service Reference (public), including AWS's own operation-to-action mapping. GCP uses `queryTestablePermissions` (needs a gcloud login, `GCP_PROJECT` and `GCP_ORGANIZATION`), which also says whether an entry belongs to the other scope, is an alias, is deprecated, or is real but only grantable through a predefined role. Azure uses the provider operation registry (needs an az login), which is exactly what a custom role is validated against; an operation no provider registers cannot be in a custom role, so the generator emits nothing for those (`azureUnregisteredOperations`). Both halves must pass.
- **GCP: a new permission also goes into `validatedGCPPermissions`** (or `validatedGCPOrgLevelPermissions`) in `providers/gcp/resources/permissions_test.go`, after it has been validated as the header of that file describes. `TestGCPPermissionsMatchValidatedList` fails `go-test-providers` on any manifest entry missing from the list. Find the missing ones without compiling the gcp package:
  ```bash
  jq -r '.permissions[], .org_level_permissions[]' providers/gcp/resources/gcp.permissions.json |
    while read p; do grep -q "\"$p\"" providers/gcp/resources/permissions_test.go || echo "$p"; done
  ```
- Every provider that accepts connections declares an asset root (ADR 031): `@root` on the resource, `option root = "<resource>"` in the `.lr`, `Root:` in `config/config.go`, core in `Requires` (ADR 042). Enforced by `providers/roots_test.go`, which also fails any new top-level resource (no dot in its name) that no root reaches: in `os` that means `alias os.unix.<name> = <name>` and/or `alias os.any.<name> = <name>` (`zfs` is the model). Provider-scoped test runs never reach this test; after adding a top-level resource run `go test ./providers/ -run TestRootedProvidersHaveNoOrphans` (needs `make test/generate` once for the mocks). Scaffolding: DEVELOPMENT.md → Creating a new provider, and `new-provider`.
- `go mod tidy` runs inside `providers/<name>/`, not the repo root, or new SDK deps stay `// indirect`. Exception: `os`, `core`, `network` and `iac` have no `go.mod` of their own and build from the root module, so their dependencies go in the root `go.mod` and `go mod tidy` runs at the repo root.

## CLI flags

A provider's connectors and flags are a public interface: scripts and pipelines use them, and a removed flag fails a scan whatever the version number says. `providers/<name>/config/cli-flags.json` records them, and CI (`make test/cli-flags`) fails on anything that breaks an existing command line against `main`:

- a connector or alias removed;
- a flag removed, unless it was already marked `plugin.FlagOption_Deprecated` and the provider's major version goes up;
- a shorthand no flag of the connector has anymore;
- a type changed, or a flag that became required.

To remove a flag, mark it deprecated, release it, and remove it in a later major version. After changing flags, run `make cli-flags/update` and commit the record. An intended break needs the `cli-flags: breaking` label on the pull request.

A shorthand means one thing across all providers, because the CLI's pre-scan puts all their flags into one set, and warns on every command when a letter has two meanings. Use the long name the letter already has (`-u` is `--user`), which CI reports otherwise. Don't move or drop a shorthand to silence that warning: that's a breaking change.

## 6. Pre-PR checklist

- [ ] `make precheck` passes. It runs the static CI checks that fail most often (gofmt, typos, copyright headers, protolint, root `go.mod`, generated files of each changed provider, the GCP validated permission list, ADR file names) on what changed since `origin/main`. No tests and no provider binaries; the slowest part is regenerating a large provider.
- [ ] `gofmt -w` on all changed `.go` files
- [ ] CLI flag records current: `make test/cli-flags` (see "CLI flags")
- [ ] Generated files current: `SKIP_COMPILE=yes make providers/build/<p>` per changed provider, then `git status --porcelain` (`.lr.go`, `.lr.versions`, `.resources.json`, `.permissions.json`); `make mql/generate` only when core or `.proto` changed
- [ ] `go mod tidy` inside `providers/<name>/` (at the repo root for `os`, `core`, `network`, `iac`) shows no diff
- [ ] `make test/lint` and `make test/go/plain` pass; `go test -v ./providers/<provider>/...` if the provider has tests
- [ ] Verified interactively (`mql shell <provider>`, queries from the ticket)
- [ ] Every new field naming another resource is a typed accessor (Step 1.5)
- [ ] Every platform and family that the change can set on an asset is in the provider's `Platforms` catalog, written by hand. A renamed platform keeps its old entry (Step 3.8)
- [ ] Pure Go logic has unit tests (Step 3.6), in the `_test.go` named after the source file; every test added can fail, any found that couldn't was removed, and each case is labelled measured or synthetic (Step 3.7)
- [ ] No spelling errors: CI runs `crate-ci/typos` (config `_typos.toml`). Fix real typos, add identifiers and product names to `_typos.toml`
- [ ] `make race/go` if touching concurrency; `make test/integration` if changing core execution

## 7. Commits

Start every commit and PR title with one of:
🛑 breaking · 🐛 bugfix · 🧹 cleanup/internals · ⚡ speed · 📄 docs · ✨⭐🌠 features (smaller to larger) · 🌟 headline feature, one the monthly release announcement would list as a top-level item (use it sparingly) · 🌈 visual · 🐎 race fix · 🌙 MQL changes · 🟢 fix tests · 🎫 auth · 🐳 container

In `git commit -m`, `gh pr create --title`, and commit-message HEREDOCs. Pick the dominant kind when a change spans several. 🎉 is the provider release prefix that the release tooling writes; don't use it for other changes.

No Claude session IDs in git: no `Claude-Session:` trailer, no `claude.ai/code/session_…` URL in a commit message, no session URL in a PR body. This overrides any harness default. (`Co-Authored-By: Claude …` is fine.)

**New ADRs are named by the UTC minute they were created**, `docs/adr/ADR-YYYYMMDDHHMM-short-title.md` (`date -u +%Y%m%d%H%M`), and cited as `ADR-YYYYMMDDHHMM`. Never add a new three-digit `NNN-` ADR; existing ones keep their numbers. See `docs/adr/README.md`.

**Public repo: never identify a customer.** No customer names in commit messages, PR titles or bodies, branch names, code comments or test fixtures. Never link to or cite an issue or repository that tracks a customer report, and leave out contact names, emails and hostnames from one. Describe the problem by its software, platform and symptom ("Debian hosts with ZFS installed"), not by who reported it.

Anticipate needs, offer options where they apply, think ticket → solution → codebase.
