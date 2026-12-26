# ADR-202612211412: Open files and memory regions of a process

- **Status:** Proposed
- **Date:** 2026-12-21
- **Deciders:** TBD
- **Consulted / Informed:** owners of the os provider

## Context

The `process` resource reports a process's command, executable, state, flags
and SELinux context. It does not report what the process holds: the files it
has open and the memory it has mapped. Both answer questions that the command
line cannot:

- a process still running a binary or library that was replaced on disk
  (a package update without a restart) maps a file marked deleted;
- a process that holds a deleted log or data file keeps its disk space in use
  and hides the content from anyone listing the directory;
- a process that executes code from a memfd, or from memory that is writable
  and executable at once, runs code that exists in no file on disk;
- which process holds a given file, socket or device open.

On Linux the kernel publishes both in `/proc/<pid>`:

- `fd/` holds one symbolic link per open descriptor. Its target is a path, or
  a name for what has none: `socket:[<inode>]`, `pipe:[<inode>]`,
  `anon_inode:<kind>`, and `/memfd:<name> (deleted)` for a memfd. The kernel
  appends ` (deleted)` to a path whose file was removed.
- `maps` holds one line per mapped region: address range, permissions, offset,
  device, inode and path (proc_pid_maps(5)).

The os provider already reads `fd/` for one purpose: `ports` maps socket
inodes to processes (`ListSocketInodesByProcess`). Over a connection that is
not local, such as a running container, it reads all processes' fd links with
one command, because each file read under `/proc` is a command of its own.

Reading `fd/` and `maps` of another process is guarded by the same ptrace
access check. Measured on Linux 6.18 in alpine:3.20 and debian:12 containers:

| scan runs as | target process | `ls fd/` | `readlink fd/N` | `cat maps` |
|---|---|---|---|---|
| root, container without CAP_SYS_PTRACE | nobody | lists | refused | refused |
| nobody | root | refused | refused | refused |
| root on the host | any | lists | resolves | reads |

## Decision

Add two fields to `process`, both Linux only:

```
openFiles() []process.openFile          // fd, type, path, deleted, file()
memoryRegions() []process.memoryRegion  // type, address, sizeBytes,
                                        // permissions, offset, device, inode,
                                        // path, deleted, file()
```

1. **Open files of all processes are read once.** The first `openFiles` of a
   scan reads every process's descriptors and caches them on `processes`.
   Locally that is a readdir and a readlink per descriptor. Over a connection
   that reads `/proc` with commands, it is one POSIX shell command that prints
   NUL-separated records, so a path with a newline cannot break it, and that
   runs on BusyBox (no GNU `find -printf`). Memory maps are read per process,
   when asked: there is no list-wide question that needs all of them at once,
   and a map has tens to hundreds of lines.
2. **The kernel's name stays the value.** `path` is the link target without
   ` (deleted)`, which becomes the `deleted` boolean. `type` is derived from the
   target's form: `file`, `socket`, `pipe`, `anonymous`, `memfd` or `other`.
   `address` stays the hexadecimal range as printed, because the vsyscall
   page lies above the largest int64. A memory region has a `type` as well:
   the kernel marks memfds and shared memory (`/SYSV<key>`, `/dev/zero`) as
   deleted although they never had a file, so `deleted` is only true for a
   `file`. Otherwise every process with shared memory, such as a PostgreSQL
   server, would look as if it ran a deleted file.
3. **A refusal is an error, never an empty list.** When the scan may not read
   a process's descriptors or map, the field is a `Forbidden` error for that
   process, as ADR 046 requires. An empty list would claim the process holds
   nothing. The descriptor dump marks a process whose directory cannot be
   listed, and one whose links cannot be resolved (the kernel allows all of a
   process's links or none), and both become the same error. A process that
   exited after it was listed holds nothing, so its field is an empty list;
   over SSH that is always so for the `ps` that made the list. A process that
   started after the descriptors were read is a `NotFound` error.
4. **`file` resolves only when the path names the scanned file.** It is null
   for anything that is not a file, for a deleted file, and for a process in
   another mount namespace than the scan. A container's process seen from the
   host has its own `/usr/bin/python`; resolving that path on the host would
   report the host's file with confidence. The namespace links
   (`/proc/<pid>/ns/mnt`) are compared once per process, and only when `file`
   is read.
5. **Other systems are null.** Windows, macOS and other Unix systems have no
   `/proc`; both fields are null there. The process managers that serve Linux
   (`/proc` locally and over containers, `ps` over SSH) implement a new
   `ProcessFileReader` interface; a manager without it leaves the fields null.

## Security implications

- The fields expose paths that processes hold open and map, which can name
  user files, sockets and devices. They expose no content: no file is read
  through them unless a query follows `file` and reads its content, which the
  `file` resource already allows.
- Access is what the kernel grants the scanning user. The provider does not
  try to widen it, and reports a refusal as an error so a policy cannot pass
  on a process it could not see.
- `file` refuses to cross mount namespaces, so a host scan cannot attribute a
  container's file to the host (a false negative on an integrity check, or a
  false positive on a deleted-binary check).
- The dump command is a fixed string; no value from the target reaches a
  shell command. The per-process commands interpolate only the pid, an
  integer.

## Performance implications

- Nothing is read unless a query uses the fields. `processes.list` does not
  read descriptors or maps.
- Open files: one command for all processes over a container or SSH; locally
  a readdir per process and a readlink per descriptor, the same work the
  socket lookup for `ports` already does. The two are not merged: `ports`
  runs on far more scans and needs only sockets.
- Memory regions: one read (or one `cat`) per process asked about.
- `file`: two readlinks (or one command) per process, cached.
- Measured locally with 85 processes: the dump command's output was 3.9 KB.

## Consequences

### Positive

- Deleted-but-running binaries, held deleted files, memfd execution and
  writable-executable memory become checkable on Linux hosts and containers.
- Local and container connections give the same answers. The command path,
  which SSH also uses, was verified in BusyBox and Debian containers; SSH
  itself was not verified.

### Negative

- Linux only. macOS (`lsof`, `vmmap`) and Windows need their own
  implementations.
- A scan without root, or a container scan without CAP_SYS_PTRACE, gets errors
  for other users' processes. That is the correct answer, and it makes
  `processes.all(openFiles.none(...))` fail on such scans rather than pass.
  `processes.where(openFiles.any(...))` and `processes.none(...)` leave out a
  process whose field is an error, so a check has to use the `all` form.
- `file` is null for every process in another mount namespace, even when the
  file happens to be shared (a bind mount). On a host that includes systemd
  services with a sandbox such as `PrivateTmp`, whose binaries are the host's.

### Follow-up

- macOS and other Unix systems through `lsof`.
- Resolving `file` inside another mount namespace through
  `/proc/<pid>/root`.
- Socket entries could link to the `ports` resource they belong to.

## Alternatives considered

### Option A - Read descriptors per process over every connection

Simplest, but over a container each readlink is a `docker exec`: a host with
hundreds of processes and thousands of descriptors would run thousands of
commands. The socket lookup moved away from this for the same reason.

### Option B - Return an empty list for a refused process

Matches what `ls` without permission shows, and keeps `processes.all(...)`
passing. Rejected: it reports "holds nothing" for a process that was not read,
which is the silent pass ADR 046 removes.

### Option C - Resolve `file` from the path alone

Correct for every process in the scan's mount namespace, which on most hosts
is all of them. Rejected because on container hosts it is wrong exactly for
the processes most worth checking, and wrong in the direction that looks
right.

### Option D - Use `lsof` everywhere

One tool across Linux and macOS. Rejected for Linux: `lsof` is missing from
most container images and minimal hosts, its output format varies across
versions, and `/proc` already holds the same data.

## References

- proc_pid_fd(5), proc_pid_maps(5), memfd_create(2)
- ADR 046: errors as kinds
- `providers/os/resources/processes/openfiles.go`
- `providers/os/resources/processes_openfiles.go`
