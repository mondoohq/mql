# ADR-202612180438: File hashes and timestamps on the file resource

- **Status:** Proposed
- **Date:** 2026-12-18
- **Deciders:** TBD
- **Consulted / Informed:** owners of the os provider

## Context

The `file` resource reports a path's existence, content, size, ownership and
permissions. It does not report what identifies a file's content without
reading all of it into the query (a hash), or when the file last changed. Both
are basic inputs for integrity and incident-response checks:

- whether a binary or configuration file matches a known-good or known-bad
  digest, without returning the content (`file.content` is capped at 128 MiB,
  and a query that only needs a digest should not ship the bytes);
- whether a file changed recently, and whether its metadata changed after its
  last write (an inode change time later than the modification time is what a
  timestamp reset by `touch -d` leaves behind);
- whether two paths are hard links to the same file (the inode).

The data is already within reach. `afero.Fs.Stat` returns `ModTime()` on every
connection, and its `Sys()` result carries more, depending on the connection:

| connection | `Sys()` | modified | accessed | changed | inode |
|---|---|---|---|---|---|
| local Linux, macOS; `fs` and device connections | `*syscall.Stat_t` | yes | yes | yes | yes |
| local Windows | `*syscall.Win32FileAttributeData` | yes | yes | no | no |
| SSH (`cat`), running container, other command-based stat | `*shared.FileInfo` from `stat -c`/`stat -f` | yes | yes, once kept | no | no |
| SSH over SFTP | `*sftp.FileStat` | yes | when the server sends it | no | no |
| WinRM | `*cat.Win32FileAttributeData` | yes | yes | no | no |
| container image, tar | `*tar.Header` | yes | PAX/GNU headers only | PAX/GNU headers only | no |

The command-based stat already prints the access time (`%X` on Linux, `%a` on
the BSDs and macOS) and dropped it while parsing.

## Decision

Add seven computed fields to `file`:

- `modified`, `accessed`, `changed` (`time`) and `inode` (`int`), all from one
  `Stat` of the path, cached on the resource. Symbolic links are followed, like
  `size` and `content`. Each is null for a path that does not exist and where
  the connection does not report it, as in the table above. A time of zero or
  of the Unix epoch is null: reproducibly built image layers set every time to
  the epoch, and reporting 1970 would be a confident wrong answer.
- `sha256`, `sha1`, `md5` (`string`, lower-case hex), computed together in one
  streaming read through the connection's filesystem (`io.MultiWriter`), and
  cached. Only a regular file (after following links) up to 1 GiB is hashed; a
  directory, FIFO, device, socket or larger file is an error, checked before
  the file is opened and again on the opened file, with the read itself
  bounded so a file that grows while it is read is an error rather than the
  hash of a prefix. A missing path is null. A refused stat or open is
  `llx.Forbidden`.

The command-based stat keeps the access time it already reads
(`shared.FileInfo.FAccessTime`, exposed as `AccessTime() (time.Time, bool)`).
The resource reads the other connections' `Sys()` types directly.

`changed` and `inode` are not added to the stat command's output in this
change. That command runs for every file stat over SSH and in running
containers, and its output format is pinned by fixtures measured on real
hosts; extending it is a separate change.

## Security implications

The fields expose metadata and digests, not content. A digest of a
low-entropy secret file (a short password in a file) can be brute-forced
offline; `file.content` already returns such a file in full to the same
caller, so no new access is granted. MD5 and SHA-1 are offered for matching
published indicators and package manifests, which still use them; they are not
collision-resistant and the field documentation names SHA-256 first. Hashing
reads the file with the scanner's privileges, the same as `content`; a refused
read is reported as forbidden, never as an absent file.

Reading a file for its hash can move its access time on filesystems that
record it, as reading `content` does. The `accessed` documentation says so.

## Performance implications

The timestamps cost one `Stat` per file resource, cached, and shared by all
four fields. On command-based connections the stat result is already cached by
the stat helper, so a query that also reads `size` or `permissions` adds no
command.

A hash reads the whole file through the connection. Locally that is disk
speed; over SSH it moves the file's bytes over the connection (about 10 s for
1 GiB at 100 MB/s). The 1 GiB cap bounds the worst case. All three digests come
from one read, so asking for two of them does not read twice. Memory use is
constant (the copy buffer).

## Consequences

### Positive

- Integrity and recent-change checks can be written against `file` on every
  connection, with the same field names.
- Hard links can be recognized by `inode` where the asset reports it.

### Negative

- `changed` and `inode` are null over SSH and in running containers until the
  stat command reports them.
- Hashing a large file over a slow connection is slow; the cap is the only
  bound.

### Follow-up

- Report the inode change time and the inode from the stat command (`%Z`,
  `%i`; `%c`, `%i` on the BSDs), with fixtures measured on real hosts.
- Compute the hash on the target with `sha256sum`/`Get-FileHash` over
  connections that run commands, to avoid moving the file's bytes.

## Alternatives considered

### Option A - Extend `shared.FileInfoDetails` and every `FileInfo` implementation

Rejected for this change: it touches nine connection implementations to carry
values that `Stat().Sys()` already carries, and `FileInfo` is called for every
`exists`, `size` and `permissions` read, so it would widen a hot path for
fields most queries never ask for.

### Option B - Hash on the target with a command

Rejected as the only path: it needs a hashing tool on the target (not on
images, snapshots or minimal containers) and output parsing per platform. The
streaming read works on every connection; offloading to a command is a
follow-up optimization.

### Option C - A separate `file.hash` resource

Rejected: a hash is a property of the file, and a separate resource adds an
`__id`, a cache entry and a second way to name the same path.

## References

- `providers/os/resources/filehash.go`, `providers/os/resources/filemeta.go`
- `providers/os/connection/local/statutil/stat.go`
