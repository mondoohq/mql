# ADR-202612171249: Provider diagnostics: counters and profiles over the plugin protocol

- **Status:** Proposed
- **Date:** 2026-12-17
- **Deciders:** @AdamVB
- **Consulted / Informed:** owners of the provider runtime and of the os provider; cnspec support bundle owners

## Context

A support bundle has to answer "where did the CPU and memory go while the scan
ran". Most of that work does not happen in the process that collects the
bundle. Each provider except the builtin core provider is a separate process,
started through go-plugin and spoken to over gRPC. The os provider starts
further processes for the commands it runs: on Windows, almost every one is
PowerShell. Native Windows reads run inside the os provider and inside the
system services that answer them (LSA, the service control manager, WMI).

The host process can see a provider from outside: its PID, CPU time and
memory. It cannot see what the provider spent them on: which commands it ran
and for how long, which native reads it made, how many fell back to
PowerShell, or where in its code the CPU went. `runtime/pprof` and
`runtime/metrics` in the host cover the host only.

Three constraints shape the design:

- The provider for the connection is started before the scan command runs
  (`runtime.UseProvider` in the CLI setup), so a setting made by the scan
  command, such as an environment variable, does not reach it.
- A provider can start, restart or be shut down at any point in a scan.
- Providers from earlier releases must keep working with a newer host, and
  the reverse.

## Decision

1. **A `Diagnostics` RPC on `ProviderPlugin`**, with three actions:
   - `ACTION_START` turns counters on; with a `profile_dir` it also starts a
     CPU profile and heap profiles. With a `log_level` it lowers the
     provider's log level to that, if the provider logs less; `ACTION_STOP`
     restores it.
   - `ACTION_STOP` turns them off and returns the counters, the profile files
     written and any warnings.
   - `ACTION_SNAPSHOT` returns the counters and changes nothing. An unset
     action does the same.

   The RPC is optional for implementations. `GRPCServer` embeds
   `UnimplementedProviderPluginServer`, so a provider built before this change
   answers `codes.Unimplemented`. The host reports that as "provider X V was
   built without diagnostics support" and goes on. Go callers reach it through
   a separate `DiagnosticsClient` interface, so `ProviderPlugin` is unchanged
   for implementations outside this repository.

2. **`providers-sdk/v1/diagnostics`** is process-wide state in each provider:
   - Counters (count, errors, total and longest duration, by name) through
     `Record` and `Time`. While diagnostics are off, `Record` is one atomic load.
   - A CPU profile for the whole collection.
   - A heap profile at each new peak of the Go runtime's footprint, checked
     every 10 s, written at 25% growth at most once a minute, up to 10 of them.
     The last is written at stop.

3. **The host follows providers through a scan.** `StartProviderDiagnostics`
   starts diagnostics in every running provider process. While diagnostics
   are on, the connect function, which serves both first starts and restarts,
   starts them in every new provider process. A provider shut down mid-scan
   is stopped, and its result kept, before its `Shutdown` RPC.
   `GRPCServer.Shutdown` also stops profiling, so a provider shut down by a
   host that did not stop it still flushes its CPU profile.
   `RunningProviderProcesses` exposes each running provider's name, version
   and PID, so the host can measure the process from outside.

4. **The os provider counts its work:**
   - `command/<name>` for every local command. The name is the program, or the
     first word of a shell command line. A PowerShell run is named by the
     first cmdlet that is not output plumbing and, if the script names one,
     the WMI class it queries, such as `powershell/get-ciminstance/win32_product`.
   - `native/<name>` for each of 27 native Windows code paths.
   - `fallback/<name>` when a native path fails and PowerShell answers instead.

5. **Profile samples name the counted work.** While a process profiles,
   `diagnostics.Time` sets the pprof label `mql.work` to the counter name on
   the calling goroutine until the work is done. Goroutines started meanwhile
   inherit it, which covers the goroutines `os/exec` starts to copy a
   command's output. The os provider starts counting a command before the
   process starts, so the label covers the whole wait for it.

   This exists for Windows, where Go's CPU profiler samples threads blocked
   in system calls as well as running ones (`profileLoop` in the runtime
   suspends every thread on each tick). A provider waiting for PowerShell
   shows that wait as samples in `runtime.cgocall`, and without a label
   nothing in the stack says which command it was. With the label, `go tool
   pprof -tagleaf=mql.work` puts the command's name at the leaf of each
   stack.

   Labels are flat, not nested. Nesting would need a `context.Context` to
   carry the outer labels into the inner work, and resource methods and
   commands do not take one. Counted work does not nest in practice: a native
   read that fails returns before its PowerShell fallback starts.

6. **Provider output can be copied.** `SetProviderOutput` installs a function
   that receives every line a provider process writes to stderr, with the
   provider's name, version and PID, and returns whether the terminal gets
   the line as well. The writer go-plugin copies a provider's stderr to is
   fixed when the provider starts. The provider for the connection starts
   before a caller such as a support bundle exists, so a hook read on every
   line is the only way for that caller to receive the provider's output.

   The terminal is the caller's choice because of how go-plugin reads the
   output: one goroutine per provider reads its stderr pipe and writes each
   line on. While that write blocks, nothing reads the pipe, and once the
   pipe fills, the provider blocks on its next log line. A provider asked to
   log at debug prints about two lines per command, and a terminal that
   writes slowly then holds the provider up. A caller that raised the level
   only to keep the lines can leave them off the terminal.

## Security implications

- Counter names are reduced to short tokens of `[a-z0-9._-]` built from a
  program name, a cmdlet name and a WMI class name. They never contain a
  command's arguments, paths or values. Unit tests cover the reduction
  (`commandname_test.go`). The full scripts are already part of the policy
  bundle, which the support bundle also holds.
- The RPC adds no listener. It runs on the existing plugin channel, after the
  go-plugin handshake, with the transport that channel already uses.
- Profiles are written only to the directory the host names, and the host
  names one only when the user asks for an extended support bundle. A CPU
  profile holds function names and sample counts. A heap profile holds
  allocation sites and sizes. Neither holds the contents of memory.
- A provider can write files to `profile_dir`. It runs as the same user as
  the host and could already write there. The directory is an absolute path
  the host chose, so it is not checked against a base directory: the host
  that sends it also launched the provider, and controls its arguments and
  environment already. The file names are built from the name the host
  sends, reduced to `[A-Za-z0-9._-]`, and the PID, so every profile lands
  directly inside `profile_dir`; a unit test covers names such as
  `../../escape`.
- With `log_level`, a provider logs at debug level for the rest of the scan,
  and `SetProviderOutput` lets the host keep those lines. The os provider's
  debug log holds every command line it runs, with arguments: the commands in
  the policies, and commands it builds from what it finds on the host (package
  names, file paths, service names). A search of provider debug log calls for
  password, secret, token, credential and key names found names and IDs
  logged, such as a secret's name or an API key's ID, and no values. That is a
  search, not a proof. The host decides where the lines go; cnspec's support
  bundle writes them to `debug.log` (see cnspec's ADR 0023).

## Performance implications

- **Diagnostics off** (every scan without the support bundle flags): one
  atomic load per counted command or native call, next to the cost of
  starting a process or making a system call.
- **Diagnostics on:** a mutex and a map update per counted event.
- **Profiling on (extended bundles only):** a 100 Hz CPU profile, plus at
  most one heap profile a minute, ten in all. Each heap profile is a few tens
  of kilobytes. Labeling counted work costs two `SetGoroutineLabels` calls,
  each a small map allocation, per command or native read.
- **Provider output hook:** one atomic load per write while no function is
  installed. With one installed, the provider's lines are split as they are
  written.
- **Debug logging in providers** (`log_level`): the os provider logs two
  lines per command. It does not log per resource field.
- **Measured, for the whole support bundle feature** (this RPC, the counters
  and the cnspec-side sampler together), against the same bundle without
  them. Medians of interleaved runs:
  - Debian 12, 2 vCPU: 3.39 against 3.28 CPU-seconds per scan (5 runs each),
    before providers logged at debug level for the bundle.
  - Windows Server 2025, 2 vCPU: 13.23 against 12.86 CPU-seconds (3 runs
    each), with providers logging at debug level into the bundle. Wall time
    was unchanged, at a median of 19.1 s for both.

  With the flags off, CPU was unchanged within noise: medians of 2.70 against
  2.68 CPU-seconds on Debian and 12.14 against 12.52 on Windows. Those
  comparisons build against two different revisions of this repository.

## Consequences

### Positive

- A support bundle names the work behind a provider's CPU: which commands it
  ran, how often and for how long; how many native reads it made; how many
  fell back.
- Profiles of every provider process, not only of the host.
- No change for providers or hosts that do not use the RPC.

### Negative

- The plugin protocol gains an RPC that has to be kept.
- Counters are per process, not per asset. A provider that scans several
  assets reports their sum.
- On Windows, Go's CPU profiler samples threads blocked in system calls, so a
  provider's CPU profile shows where it waits as well as where it computes.
  In one Windows Server 2025 scan, the os provider's profile held 25 s of
  samples over 19 s, while the operating system measured about 1 s of CPU
  for the process. The `mql.work` label names the command or native read
  behind those samples, but samples outside counted work, such as a wait
  inside a WMI call that is not counted, still read as CPU.
- Labels are flat: work counted inside other counted work leaves the outer
  work unlabeled for the rest of it.

### Follow-up

- Native reads gated on the connection type and operating system, rather
  than on `WindowsNative`, are not counted yet: the installed-application
  registry reads and the WMI platform detector.

## Alternatives considered

- **An environment variable read at provider start.** It does not reach the
  provider for the connection, which starts before the scan command runs. It
  could not stop profiling cleanly, and it could not return counters.
- **Timings parsed from provider debug logs.** Parsing log text for numbers
  is fragile against wording changes, and a provider does not log a native
  read's duration.
- **A wall-clock profiler (fgprof) instead of labels.** It samples every
  goroutine, waiting or not, on every platform, so it would make the Linux
  and macOS profiles show waits too. It does not say which command a wait
  was for either, and it reads every goroutine's stack on each sample
  (`runtime.GoroutineProfile`, 99 times a second by default), a cost that
  grows with the number of goroutines.
- **Each provider writes its log to a file in the bundle.** That needs a path
  per provider process, loses the order between the provider's lines and the
  host's, and misses output that does not go through the logger, such as a
  panic.
- **A pprof HTTP endpoint in each provider.** It opens a listening port on
  production hosts and needs a collector to fetch from it.
- **Counters in the host only.** The host sees RPC durations, not what a
  provider did inside them. One `GetData` call can run a command, read the
  registry and fall back to PowerShell.

## References

- `providers-sdk/v1/plugin/plugin.proto`: `Diagnostics`
- `providers-sdk/v1/diagnostics/`
- `providers/diagnostics.go`
- `providers/output.go`: `SetProviderOutput`
- `providers/os/connection/local/commandname.go`
- `providers/os/connection/shared/native_diagnostics.go`
- cnspec: `docs/adr/0023-resource-usage-in-the-support-bundle.md`
