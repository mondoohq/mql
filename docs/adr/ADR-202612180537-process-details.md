# ADR-202612180537: Parent, user, working directory, start time and resource use of a process

- **Status:** Proposed
- **Date:** 2026-12-18
- **Deciders:** TBD
- **Consulted / Informed:** owners of the os provider

## Context

`process` reports a pid, a state, an executable name, a command line, its
flags and its SELinux context. The questions asked most often about a running
process need more:

- which process started it (a shell under a web server, a miner started by a
  cron job), which needs the parent;
- which account it runs as (a network daemon running as root), which needs the
  effective user;
- where it runs from (a process whose working directory is `/tmp` or
  `/dev/shm`), which needs the working directory;
- how long it has run and what it uses (a process started minutes ago, one
  holding gigabytes of memory), which needs the start time, the resident
  memory and the CPU time.

The process managers do not all read the same source. Linux reads `/proc`,
from files locally and with one shell command over any other connection that
runs commands (a running docker container); SSH to Linux runs `ps` and falls
back to `/proc`; other Unix systems run `ps`; Windows runs `Get-Process` or the
native process API. The listing of each is already tuned for one read, and the
open changes to those managers touch the listing code.

## Decision

Add five computed fields to `process`: `parent() process`,
`workingDirectory() string`, `startTime() time`, `residentMemory() int` (bytes)
and `cpuTime() time` (a duration). `user() user` was planned here as a sixth,
but #14462 shipped it first from the listing's uid, so this change keeps that
one and does not add its own.

All five come from one read of every process, made the first time any of them
is asked for and cached on the `processes` resource, so a query over every
process reads them once. A manager that reads details implements a new
`ProcessDetailer` interface beside `OSProcessManager`, in new files, leaving
the listing code as it is:

- **Linux** (local, SSH, running containers): `/proc/<pid>/stat` for the
  parent, the CPU ticks and the start offset; the `Uid` (effective) and `VmRSS`
  lines of `/proc/<pid>/status`; `readlink /proc/<pid>/cwd`; `btime` from
  `/proc/stat`. Locally the files are read directly. Elsewhere one command
  reads them all; it uses POSIX sh, `sed`, `cat` and `readlink`, and runs under
  BusyBox. The start time is the boot time plus the start offset over the
  clock tick rate (`getconf CLK_TCK`, 100 when it is missing). The fields are
  counted from the last `)` of the stat line, since a process name can hold
  spaces and parentheses.
- **Other Unix**: `date +%s; ps -A -o pid= -o ppid= -o uid= -o rss= -o time=
  -o etime=`. The start time is the target's clock less the elapsed time, to
  the second. `ps` has no working directory, so it is null.
- **Windows**: no details yet; every field is null.

`parent` is a typed reference, not a raw id. It is null for a
process without one (ppid 0) and for a parent the listing does not hold, such
as the runtime outside a container. A failed read is an error on every field; a
process that exited between the listing and the read is null.

## Security implications

The fields read process metadata the scan could already read through `ps` or
`/proc`; no command line, environment or memory content is added. The working
directory of another user's process needs root, as `ps` and `lsof` need it;
without it the field is null for those processes, never an empty string. The
command takes no input from the target: it runs a fixed script, and pids are
read from its output, never put into a command.

## Performance implications

One read for every process, only when a detail field is asked for, and
cached. Locally that is three small file reads and one `readlink` per process.
Over a remote connection it is one command whose output is about 400 bytes per
process (40 KB for 100 processes). Queries that do not ask for these fields do
no extra work.

## Consequences

### Positive

- Process-tree, privilege and recent-start checks can be written in MQL on
  Linux and Unix.
- The listing code and its open changes are not touched.

### Negative

- Windows answers null until a Windows implementation exists.
- On Unix systems other than Linux the start time has a resolution of one
  second and there is no working directory.
- The details are a second read beside the listing, so a process started
  between the two has a listing entry and null details until the next scan.

### Follow-up

- Windows: `Win32_Process` (ParentProcessId, CreationDate, WorkingSetSize,
  KernelModeTime and UserModeTime) or the native process API, and the owner.
- The `ps` path is unverified on macOS, the BSDs, Solaris and AIX.

## Alternatives considered

### Option A - Extend `OSProcess` and every listing

Rejected: the listing runs for every query over processes, including the
policies that only filter by executable, and each manager would read more per
process for fields most queries never ask for. It would also rewrite the code
the open listing changes touch.

### Option B - A raw `ppid` and `uid`

Rejected: both name modeled resources, so they are references. A raw `ppid`
would make the process tree a join in every query.

### Option C - Per-process reads

Rejected: one command per process over SSH turns a 200-process host into 200
round trips.

## References

- `providers/os/resources/processes/detail.go`
- `providers/os/resources/processes_detail.go`
- proc_pid_stat(5), proc_pid_status(5)
