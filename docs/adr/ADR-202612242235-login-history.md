# ADR-202612242235: Login history

- **Status:** Proposed
- **Date:** 2026-12-24
- **Deciders:** TBD
- **Consulted / Informed:** owners of the os provider

## Context

`sessions` lists the logins open right now. Nothing answers who logged in
last week, from where, or which attempts failed. Linux records this in three
places:

| file | holds | readable by |
|---|---|---|
| `/var/log/wtmp` | logins, logouts, boots, shutdowns (utmp records) | everyone |
| `/var/log/btmp` | failed logins (utmp records) | root |
| `/var/lib/wtmpdb/wtmp.db` | logins and logouts (SQLite), the replacement for wtmp | everyone |

What real systems do with them, measured on 2026-12-24:

| | debian:12, OpenSSH 9.2 | debian:13, pam_wtmpdb 0.73 |
|---|---|---|
| wtmp | login records, no logout record from sshd | login records, no logout record from sshd |
| wtmpdb | none | the same logins to the microsecond, with logouts; the database is in `/var/log`, with a symlink at the upstream path |
| btmp | failed SSH logins | present and empty: sshd is built without btmp support |

An SSH command without a terminal is in none of them.

The size of a utmp record depends on the architecture. glibc uses 384 bytes
with 32-bit times on x86_64, and 400 bytes with 64-bit times on aarch64
(compiled from the glibc 2.39 headers of both). The file does not say which.

## Decision

Add `logins`, a list of `login` records, with `failures` for the attempts.

1. **Read the files, not the output of `last`.** The history is then also
   available on images and mounted disks, and does not depend on which of
   `last`, `lastb` and `wtmpdb` is installed (debian:13 has no `last`).
2. **Always read both wtmp and wtmpdb, and merge.** A wtmp file being present
   does not mean that it is in use. Records with the same user, terminal and
   login second are one login. `sources` says where it was found.
3. **Detect the record layout from the content.** Read with the wrong size or
   byte order, the type field soon holds something that is not a type. The
   384-byte and 400-byte little-endian and the 384-byte big-endian layouts
   are supported; other content is a `MalformedData` error.
4. **`loggedOutAt` holds only a recorded end:** the logout of the terminal, or
   a clean shutdown. `last` also prints the start of the next login on the same
   terminal as the end of the previous one, which on debian:12 was seconds
   late and can be days late. That guess is not repeated: the field is null.
5. **Failures are a separate field.** btmp needs root, so a scan without it
   gets `Forbidden` for `failures` and still gets the logins.
6. **No file at all is `NotFound`, not an empty list.** alpine:3.20 keeps no
   login history. "Nobody logged in" would be a false statement there.
7. **The read is bounded, and says when it was cut.** btmp grows with every
   password guess on a server reachable from the internet. `max` (default
   10000) keeps the newest entries, at most the last 64 MiB of a file are read,
   and `truncated` and `failuresTruncated` are true when older entries were
   left out. `since` limits the list by time.
8. **What was entered as a user name is not reported unless it is an account.**
   sshd stores the name as entered, and people type their password there by
   mistake. `failures.userName` is set only for a local account or a user that
   has logged in before; the second covers directory accounts.
9. **Warn about an exposed password instead.** `possiblePassword` is true when
   the entered name is not an account and is either written like a password, or
   was followed within two minutes by a successful login from the same place
   and is no misspelling of that user. `nextLogin` is that login, which names
   the person who should change the password. The value itself is never in a
   field, an ID, an error or a log message. login(1) records `UNKNOWN` for
   such a name (measured on debian:12), which is not a password.
10. **Linux only.** macOS, the BSDs, AIX and Solaris use other formats and are
   `NotApplicable`. So is Windows, whose history is in the Security event log.

## Security implications

- Account names and source addresses of people enter the scan result, when a query
  asks for them.
- **btmp can hold passwords in clear text**, entered at the user name prompt by
  mistake. They are withheld and flagged, as decided above. The flag is a
  heuristic in both directions: a wrong user name that is no typing error, and
  is followed by a login, is flagged too, and a password that reads like a name
  with no login after it is not.
- Withholding unknown names also hides which names an attacker tries. The
  attempts, their times and their sources are still reported.
- Remote users choose the user name, and through DNS the host name. Both are
  length-limited, and invalid UTF-8 is replaced.
- The database comes from the target, so it is opened with the existing
  protections for untrusted SQLite files.
- An attacker with root can edit these files. The history is evidence, not proof.

## Performance implications

The files are read once per `logins` resource, on first use. Measured with a
btmp of 300,000 records (115 MB): 1.5 to 2.0 s over SSH, where a query without it
takes 0.4 s, and 2.2 s over the Docker API. File handles that cannot seek, such as the
Docker API's, are read from the start.

## Consequences

### Positive

- Logins from unexpected addresses, dormant accounts and password guessing can
  be queried, on running systems and on disks.

### Negative

- An empty `failures` does not prove that there were none, as on debian:13.
- Rotated files (`wtmp.1`) are not read, so the history starts at the last
  rotation.

### Follow-up

- Rotated files.
- Failed logins from the journal, for systems without btmp support.
- macOS and Windows.

## Alternatives considered

### Option A - Parse `last -F` and `lastb`

Handles every record layout, but needs a running system and the tool, and
mixes recorded ends with guessed ones.

### Option B - One list with a type of success, failure or logout

A refused btmp would then fail the whole list, or be dropped silently.

### Option C - Extend `sessions`

`sessions` answers a different question, and checks on it would change meaning
if past logins appeared.

### Option D - Report every entered name, with a warning in the documentation

Shows which names are guessed, but copies passwords from a file only root can
read into scan results that more people can read.

### Option E - Replace unknown names with a marker or a hash

A marker says no more than null and `possiblePassword`. A hash of a short,
human-chosen password can be reversed by guessing.

## References

- utmp(5), wtmpdb(8), last(1)
- ADR 046: errors as kinds
- `providers/os/resources/loginsession/history.go`, `providers/os/resources/logins.go`
