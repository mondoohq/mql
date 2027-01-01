# Queries nobody wrote

The queries of policies are the shapes people write. The differential over
them (`TestSurveyDifferential`) says the two executors agree on those, and
nothing about the shapes next to them.

`TestFuzzDifferential` makes up queries: expressions put together at random
from values of every type, the six comparisons, `&&` and `||`, arithmetic,
and the functions on strings, lists, dicts and lists of resources, with the
types meeting in whatever pairs chance gives. About half of what it makes up
the compiler refuses. Each of the rest is run by both executors on the
recorded Linux system, and what they report has to be the same: results,
datapoints, errors, and what a scan would make of them.

    MQL_FUZZ=300000 go test -tags debugtest ./exec/vm -run TestFuzzDifferential -v
    #   MQL_FUZZ_SEED=2      another 300,000; a seed gives the same queries again
    #   MQL_FUZZ_SHOW=100    how many differences to list
    #   MQL_FUZZ_SYSTEM=kubelet      the recorded system: linux (the default),
    #                                kubelet, kubelet-aks, kubelet-eks, windows

300,000 queries take about eight seconds. With the fixes to the classic
executor listed below, six seeds, about 430,000 queries that compile, give
the same report from both executors, and every one of them runs on the vm:
it refuses none.

The values come from every recorded system in the test data: lists of users,
groups, packages, services, processes, mounts and kernel modules on the
Linux one, the kubelet's configuration on the three kubelet ones. Queries
also use properties, times and versions. With the fixes below, all five
systems pass.

## What it found in the vm

- **A null on the left of an ordering.** The classic executor's `<`, `<=`,
  `>`, `>=` and `contains` look at their left side first: with a null there
  they are false, whatever the right side is, a right side that failed
  included. The vm's own instructions for these gave the right side's error.
- **A builtin that panics.** In the classic executor a step that is never
  asked for never runs: the right side of an `||` whose left side is true,
  for one. The vm computes arguments before the call, so a builtin that
  panics on its values panicked there, and took every result of the query
  with it. A builtin's panic now fails its own step. If that step is part of
  a result, `Report` panics with it as before, for the caller that reports
  panics.
- **An element that cannot be mapped.** On the kubelet system some
  processes have details that cannot be read. `processes.map(state)` gives a
  null for those in the classic executor and the list stands; the vm failed
  the whole list, as it should for a list of values and not for the list of
  a resource. Only this recording could show it: on the Linux one every
  field of every element can be read.
- **A value of another type than announced.** The classic executor picks
  the next builtin by the type a value arrives with. The vm kept that type
  for nulls only; it now keeps it whenever it is not the announced one.

## What it found in the classic executor

Each of these is fixed in a pull request of its own. Until a fix is
merged, the fuzzer reports what it fixes as a difference between the two
executors: the vm does not copy the classic executor's bugs.

| what | query | pull request |
|---|---|---|
| the compiler panics | `empty.length` | mql#12539 |
| `keys` and `values` in another order on every run | `p["m"].keys.first` | mql#12537 |
| `map` over a list out of a dict gives the wrong value | `p["l"].map(_ == p["n"])` | mql#12538 |
| `flat` on a list out of a dict gives a list nothing works on | `p["l"].flat.any(_ == 1)` | mql#12540 |
| a null out of `+ - * /` is a time | `user(uid: 0).shell + "x" == "x"` | mql#12541 |
| the map of an empty list of resources has no element type | `users.where(uid > 99999).map(name).first == "root"` | mql#12542 |
| an `if` whose condition fails after a block has no value, and the error is lost | `if (p["s"].contains(kubelet.version)) { ... }` on a system where the version cannot be read | mql#12985 |

## What is left in the classic executor

The fuzzer lists these apart and does not count them against the vm: where
the classic executor panics there is nothing to compare, and where it fails
a step the vm has an answer for, what comes after is not comparable either.

Builtins that panic (the query fails with "panic during query execution"):

- a list put together from lists of two kinds: `users.list + [1]`,
  `[1] + ["a", "b"]` where something then looks at the elements;
- a list next to a null of its element type: `["root"] != string(null)`,
  `[1] != int(null)`;
- the last element of a mapped list out of a dict whose block failed for
  every element: `p["l"].map(_.length).last != ""`.

Steps that fail on a value of a type the next builtin does not know:

- what a search in a string out of a dict gives is a string, and a filter on
  that has no builtin: `p["s"].where(_ == "x").where(...)`;
- `map` over a list out of a dict whose block fails for every element gives
  a list of no type: `p["l"].map(_.length).unique`.

## What it does not do

No IP values, no resources reached through other resources beyond one step,
and the Windows recording holds two commands, so on that one only the values
every system has are asked. The grammar is in `fuzz_test.go`: a new value is
a line in `fuzzAtoms` or in a system's own, a new list of resources a line in
`fuzzSystems`, a new function a line in `expr`.
