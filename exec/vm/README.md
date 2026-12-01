# exec/vm

A second way to execute compiled MQL. The classic executor in `llx` stays
what it is; this is an execution mode next to it, for code that is evaluated
very often over data that is already there.

    bundle, _ := mqlc.Compile(query, props, conf)       // as always
    program, err := vm.Compile(bundle.CodeV2, schema)   // once
    if errors.Is(err, vm.ErrUnsupported) {
        // run the bundle with the classic executor
    }
    machine := &vm.Machine{Props: propValues}
    results, err := machine.Run(program, vm.FromRuntime(runtime))

`Run` gives one `Result` per statement of the query: a value in MQL's own
representation, or the error that kept it from being computed; the other
statements stand. A `Machine` reuses its memory and belongs to one
goroutine; a `Program` can be shared.

Data comes from a `vm.Data`: two methods, create a resource and read a
field. `vm.FromRuntime` adapts any `llx.Runtime`, so providers work
unchanged. A program that has its data in memory implements `Data` itself
and needs no runtime.

## Blocks

A block is a query within a query, and its value is to the block what the
results of a run are to the query: a `Record` of what its statements gave,
in their order.

    users { name uid }               // a Record per user, two results each
    sshd.config { params != empty }  // one Record, which knows the resource
    if (cond) { a == 1; b == 2 }     // one Record, or no value

A `Record` names its `BlockSpec`, which says for every result which
statement it is (by the checksum the bundle's labels are keyed by) and of
what type. A statement that failed has its error in its place and the rest
are there; the block has then failed too, with its value still there.

## Switching it on

    MQL_EXEC=vm mql run local -c 'users.where(uid == 0) { name }'

mql's own execution path (`exec.ExecuteCode` and the execution manager under
it) runs a query on the vm when the `VMExecutor` feature is active or
`MQL_EXEC=vm` is set, and on the classic executor otherwise. Without either
nothing changes. A query goes to the classic executor anyway when

- the vm refuses its code (see below), or
- the bundle asks for a newer provider than is loaded.

`ReportCounts` says how many queries `Report` ran and how many it handed back
to the classic executor. A panic during a query is reported with the
executor it ran on (`queryExecutor`).

The tests of `llx`, `mqlc`, `exec` and the core, os and network providers
pass in both modes, test for test.

## Partial values

A provider may answer with a value it could only read in part, and say which
parts are missing. Such a value has to say so in everything computed from
it. The vm keeps what is missing with the slot the value was read into, and
a result names the gaps of every slot it was computed from, as the classic
executor collects them along the code (gaps.go).

## Callers written against the classic executor

The classic executor reports by checksum, gives a block as a map with the
entries `__t`, `__s` and `_`, and reports datapoints (what an assertion
compared) beside the results. None of that is in the machine. It is one
call away:

    // in place of llx.NewExecutorV2(code, runtime, props, send) and Run
    if !vm.Enabled() || !vm.Report(code, runtime, props, send) {
        // the classic executor, as before
    }

`Report` compiles code the first time it sees it and keeps the program, so a
policy's checks are compiled once however many assets they run on. Under it
are the pieces, for a caller that wants them apart:

    program, err := vm.CompileWith(code, schema, vm.Options{Datapoints: true})
    results, err := machine.Run(program, vm.FromRuntime(runtime))
    report := program.Classic(results)   // map[checksum]*llx.RawResult

`TestSameReportAsTheClassicExecutor` holds this to what `exec.ExecuteCode`
returns, down to whether a scan would call a result passed, failed or
neither. A caller can move to the vm with this and to `Result` and `Record`
when it suits it; nothing about a query has to change for either.

Without `Datapoints` a program computes only what its statements need. That
is the mode for code that runs very often.

## Same answers

Agreeing with the classic executor comes before speed.

- Where types are known and the rule is simple, an operation is an
  instruction: field reads, equality and ordering of strings, ints and
  bools, `&&` and `||`, filters and quantifiers over lists.
- Everything else is a call of the builtin function the classic executor
  runs for that step (`llx.Detached`). Operators on dicts and mixed types,
  string and array methods and conversions are not written a second time.
- A value that cannot be had is an error in place of the value. What is
  computed from it inherits it; a filter counts the element as not matching.
- A field of a resource that is not there is null, and a field of that null
  is an error.
- An `if` whose condition cannot be had is an error if a field could not be
  read, and has no value if, say, a resource could not be created. A
  `switch` is an error either way.

`TestSameResultsAsTheClassicExecutor` and `TestSameErrorsAsTheClassicExecutor`
hold a corpus of queries to this on a recorded system. None of these rules
were chosen here. They are what the classic executor does, found by running
both on the same content.

## Recording

A scan that records (`--record`) records the reads the runtime is asked for,
and the vm asks through the same runtime. Checked on a scan of a Debian
container with the Linux security policy, all 96 queries on the vm: the same
71 results as the classic executor, and every one of the 418 fields in the
vm's recording is in the classic executor's with the same value. The classic
one has eleven entries more, all of them the resource it builds for a
filtered list (`users.where(...)`), which the vm does not build. Replayed,
either recording gives the same results on either executor.

## What is refused

`Compile` reports `ErrUnsupported`, with the reason, for code compiled with
strict null handling, for a query that has no statement with a value, and
for a few shapes of block that no shipped policy uses. A caller that falls
back to the classic executor on `ErrUnsupported` loses nothing.

Every check, asset filter and property in the policies cnspec ships
compiles.

## Further notes

- [REFERENCES.md](REFERENCES.md): references between steps, a class of bugs
  of the classic executor that the vm does not have.
- [FUZZ.md](FUZZ.md): queries made up at random, run by both executors,
  and what that found in the vm, in the classic executor and in the
  compiler.

## Comparing the two executors on real systems

    MQL_COMPARE=<policy files or directories> make test/vm/compare

runs every check, filter and query of the policies on both executors against
a system, and fails on any difference in a result, a datapoint or what a scan
would make of it. It also times a second run of everything on each executor.
The system is the local one, or

    MQL_COMPARE_ASSET=docker-container:<id>     # <connection type>:<host>
    MQL_COMPARE_INVENTORY=<inventory file>      # every asset, with credentials
    MQL_COMPARE_RECORDING=<recording file>      # replayed, not connected

`MQL_COMPARE_DISCOVER` discovers assets under each one, as a scan does (`all`,
`auto`, or a list like `namespaces,deployments`), and compares them too, up to
`MQL_COMPARE_LIMIT` assets (100). `MQL_COMPARE_RECORD=<file>` records what a
live run reads, so that the same comparison can be replayed elsewhere without
access to the system. It needs
the providers of the system installed, as a scan does. Filters are not
applied: every query runs on every asset, and what does not compile for the
asset is counted and left out.

## Measuring

These carry the `debugtest` build tag, so they stay out of `go test ./...`
and CI. Each needs its variable, except the fuzzer, which makes up 100,000
queries if MQL_FUZZ is not set.

    # share of a body of content the vm takes, and what keeps the rest out
    MQL_SURVEY=<dir of *.mql.yaml> go test -tags debugtest ./exec/vm -run 'TestSurvey$' -v
    #   MQL_SURVEY_SCHEMAS=<installed providers dir>  schemas not in this repository
    #   MQL_SURVEY_OUT=<file>                         one line per query

    # every accepted query on the recorded systems, with both executors:
    # results, blocks and datapoints, in the classic executor's form
    MQL_SURVEY=<dir> go test -tags debugtest ./exec/vm -run TestSurveyDifferential -v

    # every comparison, && and || the queries make on the recorded systems,
    # asked again the other way round: a < b as b > a, a == b as b == a
    MQL_SURVEY=<dir> go test -tags debugtest ./exec/vm -run TestSurveyMirror -v

    # every query of the policies on both executors, on a real system
    MQL_COMPARE=<files or dirs> go test -tags debugtest ./exec/vm -run TestCompareOnAssets -v
    #   MQL_COMPARE_ASSET, MQL_COMPARE_INVENTORY, MQL_COMPARE_RECORDING, MQL_COMPARE_RECORD,
    #   MQL_COMPARE_DISCOVER, MQL_COMPARE_LIMIT

    # queries made up at random, run by both executors
    MQL_FUZZ=300000 go test -tags debugtest ./exec/vm -run TestFuzzDifferential -v
    #   MQL_FUZZ_SEED=2                               which queries; 1 if not set

    # the compiled code and the program of a query
    MQL_DUMP='users.where(uid == 0).length' go test -tags debugtest ./exec/vm -run TestDumpCode -v
    #   MQL_DUMP_SCHEMAS=all                          every provider in this repository

    go test ./exec/vm -run xxx -bench .
