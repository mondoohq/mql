---
name: new-provider
description: Scaffold a new mql provider. Use when the user wants to create a new provider, bootstrap a provider, or add a new integration target (e.g., "create a provider for Datadog", "scaffold a new provider", "add a new provider").
argument-hint: "<provider-id> (e.g., datadog, snowflake, pagerduty)"
---

# Scaffold a New Provider

Create a new mql provider using the built-in scaffolding tool and walk through initial setup.

## Step 1: Gather Parameters

Use `AskUserQuestion` to collect the required parameters. Pre-fill from the skill argument if provided.

The scaffolding tool needs:
- **provider-id**: lowercase, hyphen-separated identifier (e.g., `datadog`, `google-workspace`). Used for directory name, Go package, and CLI commands.
- **provider-name**: human-readable display name (e.g., `Datadog`, `Google Workspace`). Used in help text and UI.

If the user already supplied both values (or one can be inferred from context), skip asking for that value. Always confirm what will be created before running the tool.

## Step 2: Run the Scaffold Tool

Run from the repository root:

```bash
go run apps/provider-scaffold/provider-scaffold.go \
  --path providers/<provider-id> \
  --provider-id <provider-id> \
  --provider-name "<Provider Name>"
```

The scaffold tool auto-registers the provider in `Makefile` and `DEVELOPMENT.md`.

## Step 3: Complete Manual Registration

After scaffolding, the provider must also be registered in:
- `providers/defaults.go` — the default providers list. **Do not hand-edit it**: the file is generated
  by `make providers/defaults`, which runs each provider's `gen/main.go` and builds the entry from its
  `config/config.go` (name, ID, connection types, connectors). Run it once `config.go` has the final
  connector `Use`/`Short`/`Aliases`, then check the diff touches only the new provider's entry.
- `README.md` — add a row to the provider table (alphabetically)

The defaults entry is what lets `mql shell <provider-id>` / `cnspec scan <provider-id>` on a fresh
machine know the provider exists and where to download it. Leave it out and the provider is unusable
from the tooling even after it is published. It reaches users only through an mql + cnspec release,
not a merge — see the **`provider-release`** skill.

## Step 4: Initialize the Go Module

```bash
cd providers/<provider-id> && go mod tidy
```

## Step 5: Generate Resource Code

Run from the repository root:

```bash
make providers/mqlr 2>/dev/null || true
./mqlr generate providers/<provider-id>/resources/<provider-id>.lr --dist providers/<provider-id>/resources
```

## Step 6: Return Structured Errors

Every failed call of a new provider returns a structured error (ADR 046, `docs/adr/046-structured-provider-errors.md`): an `*llx.Error` whose kind says whether the credential is wrong, a permission is missing, the feature is not there, and so on. Build this before the first resource. Added later, it means revisiting every call site.

**One classifier, in `connection/errors.go`.** Every API call goes through it, best in the one client method that all calls use. It reads what the target said first and leaves the rest to the SDK mapping:

```go
func classify(err error, permission string) error {
	if err == nil {
		return nil
	}
	var opts []llx.ErrorOption
	if permission != "" {
		opts = append(opts, llx.WithPermissions(permission))
	}

	var apiErr *APIError // the SDK's or the client's own error type
	if errors.As(err, &apiErr) {
		switch {
		case apiErr.StatusCode == http.StatusForbidden && apiErr.Code == "plan_required":
			// The body overrules the status: no permission would fix this.
			return llx.NotApplicable(err)
		case apiErr.StatusCode == http.StatusUnauthorized:
			// Only if every later call fails the same way.
			return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
		case apiErr.StatusCode == http.StatusForbidden:
			return llx.Forbidden(err, opts...)
		}
		return plugin.ClassifyHTTPStatus(err, apiErr.StatusCode, apiErr.Header)
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) || errors.Is(err, syscall.ECONNREFUSED) {
		return llx.Unavailable(err)
	}
	return err // unclassified: a wrong kind is worse than none
}
```

For an SDK that speaks gRPC, end with `plugin.ClassifyGRPC(err)` instead. Don't write your own table of status codes: `ClassifyHTTPStatus` also reads `Retry-After`, and it leaves a 500, 502 or 504 unclassified on purpose, because those tell the user nothing to do. An answer that does not decode is `llx.MalformedData`.

**Rules for the call sites:**

- A refusal is never a null, an empty list, `false` or a log line. Return the error. An empty list from a refused call makes a check over it pass.
- Null and empty are for a true "there is none", for example a 404 on an optional setting. If the API answers 404 also for "not allowed to see", it is not a true absence.
- Don't branch on `plugin.StructuredErrors()`. That flag keeps the v13 behavior of providers that shipped in v13. A new provider has none to keep.
- Wrap with `%w`. `%v`, `%s` and `errors.New(err.Error())` drop the kind.
- `Connect` returns classified errors too. A wrong or expired token has to fail there as `Unauthenticated`, not as plain text.
- `ERROR_SCOPE_ASSET` stops all further calls on the asset. Use it only when all of them would fail, never for a single 403.
- In a loop over regions, projects or accounts, one refused partition is logged and skipped so the others survive (AGENTS.md §2 Step 3). If all of them refuse, return the refusal, not an empty list.

**Test it** in `connection/errors_test.go`, against an `httptest` server so that the real client builds the error: 401, 403, the 403 that means "not in this plan" if the API has one, 404, 429 with `Retry-After`, 500 (stays unclassified), 503, a body that does not decode, and a closed port. Add one test that a resource over a refused call returns the error and not an empty value.

Look for what was missed. The first command must print nothing. Each line of the second needs a reason to answer a failed call with a null or an empty value:

```bash
grep -rnE 'Errorf\(.*%(v|s)[^"]*",.*\berr\)|errors\.New\(err\.Error|StructuredErrors\(' providers/<provider-id> --include='*.go' | grep -vE '_test|%w'
grep -rnE -A6 'err != nil' providers/<provider-id>/resources --include='*.go' | grep -vE '_test|\.lr\.go' | grep -E 'return (nil|\[\]any\{\}|""|false|0), nil|continue$'
```

## Step 7: Build and Install the Provider

```bash
make providers/build/<provider-id>
make providers/install/<provider-id>
```

Both steps are required: `build` compiles the provider binary, `install` copies it to `~/.config/mondoo/providers/` so mql can discover it.

## Step 8: Report Results

Show the user:
1. The files that were created (list the directory tree)
2. The key files they should edit next:
   - `resources/<provider-id>.lr` — resource and field definitions (schema)
   - `resources/<provider-id>.go` — resource implementations (Go code)
   - `connection/connection.go` — authentication and API client setup
   - `connection/errors.go` — the error classifier every API call goes through (Step 6)
   - `config/config.go` — CLI flags and `AssetUrlTrees` for asset discovery grouping
3. The commands to rebuild and test after making changes:
   ```
   make providers/build/<provider-id> && make providers/install/<provider-id>
   mql shell <provider-id>
   ```
4. That the work from here on is resource development, and the **`new-resource`** skill covers it: grounding the schema in a real artifact, the traps that fire at codegen, and verifying each field against a live target.

## Important Reminders

- Every source file must start with the copyright header (see AGENTS.md)
- Every resource and field in `.lr` files must have a doc-comment (see AGENTS.md for format rules)
- A new provider's first `Version` in `config.go` is the major of the mql it ships with, at `.0.0`: mql 14.x gives `14.0.0`. The scaffold sets this from the tree's mql version; check it before the first release, since a provider published on an older major (`13.0.0` while mql is on 14) needs a second bump to catch up.
- All `.lr.versions` entries for a brand-new provider should use the same version as `config.go` `Version`
- If you add `mql*Internal` structs, run `./mqlr generate` twice (second pass detects and embeds them)
- Every failed API call returns a structured error, from the first resource on (Step 6)
- Connection setup (API keys, OAuth, env vars) goes in `connection/connection.go`
- The `Platforms` catalog of the provider (`config/config.go`) is written by hand. Add one entry for each platform that the provider can set on an asset, with its name, family, kind and runtime. `cnspec policy lint` reads it from the released provider and fails a policy filter with a platform or family that it does not have (AGENTS.md Step 3.8)
