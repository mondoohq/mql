# References between steps: a class of bugs the vm does not have

Compiled MQL is a list of steps. A step names the steps it uses by number: a
reference. `users.where(uid == 0).length > 0` is five steps, the last of
which refers to the fourth, and so on back.

This note is about when a reference becomes a value. The classic executor
finds that out while the query runs. The vm decides it when the query is
compiled. A good part of the executor's bug history is in the difference.

## What the classic executor does with a reference

- It looks the value up in the cache of the block it is running, and if the
  step belongs to an outer block, walks up through the executors of the
  outer blocks (`resolveRef`, `lookupValue`).
- If the value is not there yet, it records that this step waits for that
  one (`connectRef`, the `calls` map) and runs that one first. When a value
  arrives later, from a provider, it re-runs whatever waited
  (`triggerChain`).
- Results can themselves be references, or blocks keyed by checksums, and
  are resolved once more after the run (`Dereference`).

Each of these can find nothing. What then happens is, today, one of ten
panics in `llx/llx.go` and `llx/data_conversions.go`:

    value not computed                                   (three places)
    cannot connect refs across block boundaries
    cannot trigger next call on chain because it points to a zero ref   (two)
    datapoint lookup failed / did not lookup datapoint
    no callback points
    not enough arguments for block

`refContext`, added in #8117, exists to make their crash reports readable.

## What went wrong, over the years

From this repository's history. Dates are commit dates.

**A value that was never computed, or computed when it should not have been**

| | | |
|---|---|---|
| 2021-08-18 | aaf6143d8 | an `if` without a body produced no value; the query waited for its timeout |
| 2022-07-19 | 998100bcd | recompiling `else` left entrypoints of a step that was no longer there |
| 2022-08-23 | 6d8cfdcde | a block with nothing to report never finished |
| 2023-07-17 | 7d4e8592b (#1346) | a field bound to the wrong step inside a block; `value not computed` in #1339 |
| 2025-08-14 | 6fd89bf34 (#5831) | the right side of `false && x` ran anyway, because it was a datapoint |
| 2026-09-22 | 4c25b27d1 (#10972) | inside blocks, the guarded side of `x == null \|\| x.y` ran unconditionally (#10723) |

Reports of `value not computed` that were closed without a fix being
identified: #1285, #1310.

**The wiring between steps**

| | | |
|---|---|---|
| 2020-05-19 | 7026b2199 | an error reached the step it happened at and nothing after it |
| 2021-10-15 | fa966b160 | an error was lost through a variable; `d = a - b; d.days > 0` timed out |
| 2021-11-22 | 6f21f9b0e | a step could have one waiter; two results sharing a step broke |
| 2021-11-26 | c747f0d34 | a value that arrived late was reported to nobody |
| 2023-01-05 | d6c462198 (#675) | a chain stopped while steps were still queued; the query hung (#674) |

**A reference where a value was expected**

| | | |
|---|---|---|
| 2021-11-30 | edf98ebda | elements of an array were read before their references were resolved |
| 2025-09-17 | 536762b61 | `ip(x)` inside a filter was handed the reference, not the value |
| 2025-10-29 | 264d48b65 (#6094) | compile panic on `x[y]` with `y` a variable |
| 2025-10-31 | cf7ee6bf9 (#6113) | and the run-time half of the same |
| 2025-12-02 | efda694ea (#6241) | a map literal with a reference in it panicked (#6217) |

**A type that did not survive a reference or a block**

| | | |
|---|---|---|
| 2021-11-25 | 00be223cf | a step's type was "reference", so its value was stored under the wrong type |
| 2023-11-20 | 670e06512 (#2610) | `map` over an empty list kept the list's old type and panicked downstream |
| 2024-02-26 | a6243ffbf (#3412) | an `if` that failed had the type of its condition |
| 2025-12-08 | 088918d28 (#6272) | filters asserted a list on a value that was a resource |
| 2026-05-22 | 3f2e67d5c (#7603) | `join` was typed as the array it joins |
| 2026-06-18 | 5467571f8 (#8475) | a mapped resource became a block (#8474) |

**Variables and what a block is bound to**

| | | |
|---|---|---|
| 2023-06-12 | 40fa4a3af (#1279) | a variable inside `contains` made the filter always true |
| 2026-05-25 | 47cac143d (#7940) | a named binding shadowed global names |
| 2026-08-14 | f642ddd5f (#9443) | `[asset] { name }` was bound to step 0 |
| 2026-10-15 | f31fe46d4 (#11916) | a variable was evaluated, reported and scored as a result |

## What the vm does with a reference

`vm.Compile` walks the code from its results backwards and gives every step
it needs a slot. A reference is the number of a slot from then on. The code
of a step is emitted before the code that uses it, because that is the order
the walk produces. A block is a range of the same instruction list, and what
it may use from outside is what is in scope where it is emitted.

Taking the groups above in turn:

- **Never computed, or computed when it should not be.** There is no "not
  yet". `&&` and `||` are a jump over the instructions of their right side;
  what is behind the jump does not run, and no placeholder has to be written
  for it. An `if` that does not hold is one instruction that says so.
  Nothing waits, so nothing times out.
- **The wiring.** There is none: no `calls` map, no chains to trigger, no
  waiters. An error is a value in a slot, and the instruction that reads the
  slot inherits it.
- **A reference where a value was expected.** An instruction's operands are
  slots. An array or a map with values of other steps in it is built by one
  instruction when those values are there. A result is a value; there is
  nothing to dereference after the run, and a block is a record of values
  rather than a map of checksums.
- **A reference that cannot be resolved** is found by `Compile`, which
  refuses the code (`reference to a step that does not exist`, `a block's
  parameter is used outside the block`). The query then runs on the classic
  executor. Of the ten panics above, none has a counterpart in the machine.

The shapes from the tables are in the vm's tests, under "shapes that broke
references", and are held to the classic executor's answers as it is today.

## What it does not remove

Being exact about the claim matters more than its size.

- **The last two groups are mostly the compiler's.** Types and bindings are
  decided by mqlc and written into the bundle. The vm reads the same
  bundles, so a step that mqlc types or binds wrongly is wrong in the vm
  too. What the vm adds is small: it never re-derives a type at run time.
  The classic executor types a mapped list by its first element, so an
  empty one is a list of nothing in particular (the root of #2610); a
  program knows the type the code announced.
- **Removing those needs typed references in mqlc**: a reference that says
  what it refers to and of what type, checked when the bundle is built. That
  is a change to the compiler and the bundle format, not to how bundles are
  executed.
- **The vm has bugs of its own.** One was of this family: a name given to a
  filtered list lost the fact that it was one. It showed as a wrong answer
  in a differential run, the same answer every time, with no panic and no
  hang, and was fixed in the compiler. That is the difference this note is
  about, not the absence of mistakes.
