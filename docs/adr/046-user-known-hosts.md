# ADR: cnspec User knownHosts Field

**Status:** Proposed
**Date:** 2026-07-20

---

## Context

The OpenSSH `known_hosts` file is a per-user, on-disk artifact with high security
signal that the OS provider does not expose yet. It lives under the account's home
directory, and the `user` resource already parses the sibling
`~/.ssh/authorized_keys` via `authorizedkeys(home)` and discovers private keys via
`sshkeys()`. This field follows that same pattern.

**`known_hosts`** is the client-side trust anchor for SSH host authentication:
each entry says "this hostname/address is expected to present this public key."
Auditing it matters for:

- **Trust hygiene** — stale or attacker-planted entries silently suppress the
  "host key changed" warning, enabling undetected MITM after a key rotation.
- **Weak algorithms** — `ssh-rsa` (SHA-1) host keys that are still trusted.
- **Privacy / lateral-movement mapping** — a cleartext `known_hosts` reveals the
  inventory of hosts a compromised account can reach. CIS/DISA benchmarks
  recommend `HashKnownHosts yes` so the file cannot be mined; auditing that it is
  actually hashed is a real control.
- **CA and revocation posture** — `@cert-authority` lines delegate trust to a CA
  key; `@revoked` lines blocklist keys. Both change the trust model materially.

## Decision

Add one lazily-computed field to the existing **`user`** resource, mirroring the
existing `authorizedkeys(home)` / `sshkeys()` fields:

- `knownHosts(home) knownhosts` — the parsed `~/.ssh/known_hosts` for the account.

It attaches to `user` rather than becoming a free-floating table because the file
belongs to exactly one account. Attaching reuses the account's `home` for path
resolution and keeps queries natural (`user(name: "root").knownHosts`). It is
backward compatible: the field is lazy and only runs when selected.

Introduce two supporting resources:

- `knownhosts` — a list resource wrapping a single `known_hosts` file. It has
  `init(path string)` so it can be selected directly by absolute path, which
  covers the **system-wide** file `/etc/ssh/ssh_known_hosts` that has no owning
  user.
- `knownhosts.entry` — one parsed line, carrying
  `{line, host, isHashed, type, key}`.

Field-name rationale:

- `host` (not `hostname`) matches the mixed host/address/pattern nature of the
  field.
- `isHashed` is a first-class boolean because a hashed entry's host is **not
  recoverable**; downstream queries must branch on it rather than string-matching
  a `|1|…` blob.
- `type` mirrors `authorizedkeys.entry.type` (`ssh-ed25519`,
  `ecdsa-sha2-nistp256`, …).

## Data Gathering

All reads go through `conn.FileSystem()` — no command execution anywhere — so
local, SSH, WinRM, container-image, and mounted-disk scans all behave
identically. This is the offline path by construction.

### known_hosts

**Per-user (via `user.knownHosts`)** — resolve `<home>/.ssh/known_hosts` from the
account's `home`. On Linux/macOS this is a POSIX join; on Windows the home is
already an absolute `C:\Users\<name>` path, joined with `\.ssh\known_hosts`.

**System file (via `knownhosts(path: "/etc/ssh/ssh_known_hosts")`)** — selected
explicitly by absolute path; identical parser. Default system paths are
`/etc/ssh/ssh_known_hosts` on Linux/macOS and `%ProgramData%\ssh\ssh_known_hosts`
on Windows. On Windows, per-user data lives at `%USERPROFILE%\.ssh\known_hosts`.
The byte format is identical across all platforms; only path resolution branches.

Line format — one record per line, space-separated:
`markers? host[,host2,…] type key [comment]`.

- **Hashed hosts** — with `HashKnownHosts yes`, the host field is
  `|1|<base64 salt>|<base64 SHA1 HMAC>`. Set `isHashed = true` and store the raw
  token in `host`; the original hostname is **cryptographically unrecoverable**
  (a candidate name can only be tested against the salt+HMAC), so it is never
  reversed. Consumers assert on `type`/`isHashed`, not on the opaque `host`.
- **Marker lines** — a line may be prefixed with `@cert-authority` (the host key
  is a CA that signs host certificates) or `@revoked` (the key is blocklisted).
  The marker is parsed off the front and the entry is kept, never dropped.
- **Multiple host patterns** — the host field can be a comma-separated list
  (`host1,host2,192.0.2.1`) and can include negations (`!badhost`) and wildcards
  (`*.example.com`). One entry is emitted per line, with `host` holding the raw
  (possibly comma-joined) pattern; splitting is left to the consumer so the
  "these hosts share one key" grouping is preserved.
- **Non-standard ports** — bracketed form `[host.example.com]:2222`.
- **Comments / blanks** — lines starting with `#` and empty lines are skipped;
  `line` numbers stay correct across skips.

## Resource Schema

```lr
user @defaults("name uid gid") {
  // …existing fields (authorizedkeys, sshkeys, group, loggedIn, ntuserDat)…

  // Parsed ~/.ssh/known_hosts for this user
  knownHosts(home) knownhosts
}

// SSH known_hosts
//
// A known_hosts file: its path, the underlying file, the raw content, and the
// parsed entry list. Select by absolute path
// (e.g. knownhosts(path: "/etc/ssh/ssh_known_hosts")) for the system-wide file,
// or reach it per account through user.knownHosts. `file()` and `content()` are
// pure getters (not list() deps) so that .where() works: a resource-typed field
// cannot round-trip through the filter's StoreData.
knownhosts {
  []knownhosts.entry
  init(path string)
  // Path to the known_hosts file
  path string
  // The underlying file
  file() file
  // Raw file content
  content() string
}

// A single known_hosts entry
//
// One parsed line from a known_hosts file. `host` holds the raw host field; when
// isHashed is true it is an opaque |1|… token and the original host is not
// recoverable. @cert-authority / @revoked markers are stripped from the front and
// the entry is kept. The source file is available on the parent `knownhosts`
// resource, so it is not duplicated on each entry.
knownhosts.entry @defaults("host type") {
  // Line number of the entry in the file
  line int
  // Host pattern(s); raw hashed token when isHashed is true
  host string
  // Whether the host field is hashed (|1|…); the original host is unrecoverable
  isHashed bool
  // Host key type (e.g., ssh-ed25519, ecdsa-sha2-nistp256, ssh-rsa)
  type string
  // Base64-encoded host key material
  key string
}
```

### `knownhosts.entry` fields

| Field | Type | Source |
|-------|------|--------|
| `line` | int | 1-based line number in the file |
| `host` | string | Host field verbatim (hostname/IP/pattern list, or `\|1\|…` when hashed) |
| `isHashed` | bool | True when the host field begins with `\|1\|` |
| `type` | string | Key type token (field 2) |
| `key` | string | Base64 key material (field 3) |

## Transport Compatibility

| Transport | Method |
|-----------|--------|
| Local | `conn.FileSystem()` read of the resolved path(s) |
| SSH | Same, over the SSH filesystem |
| WinRM | Same, with Windows path resolution (`%USERPROFILE%\.ssh`) |
| Container image / mounted disk | Same — pure file reads, no exec needed |

Because there is no command execution, every transport — including offline image
and container scans — behaves identically.

## Implementation

Target files:

- `providers/os/resources/user.go` — add the `knownHosts` getter next to
  `authorizedkeys` / `sshkeys`.
- `providers/os/resources/knownhosts.go` — **new**: `init`, `id()`s, `content`,
  and the `list` getter.
- `providers/os/resources/knownhosts/parse.go` — **new**: a pure,
  unit-testable `Parse(io.Reader)`.

Mirror the existing `authorizedkeys.go` per-user file parsing. The `knownHosts`
getter resolves `<home>/.ssh/known_hosts` and hands off to a `knownhosts`
resource exactly as `authorizedkeys(home)` does today; the `knownhosts.list`
getter reads through the `file` resource and runs `knownhosts.Parse`, creating one
`knownhosts.entry` per record. The parser is platform-independent — the only
platform branch is Windows path resolution in the getter.

Schema wiring:

1. Edit `providers/os/resources/os.lr` to add the `user` field and the two new
   resources above.
2. Run `make providers/build/os` to regenerate `os.lr.go` / `os.lr.json` /
   manifest.
3. Implement the hand-written getters and parsers in the `.go` files above.

## Verification

**Unit tests + fixtures** — `knownhosts/parse_test.go`:

- Cleartext single-host line → `isHashed=false`, correct `type`/`key`.
- Hashed line `|1|salt|hash ssh-ed25519 AAAA…` → `isHashed=true`, host preserved
  verbatim (not reversed).
- `@cert-authority` and `@revoked` marker lines → marker stripped, entry kept.
- Comma-separated host list and `[host]:port` → single entry, host verbatim.
- Comment/blank lines skipped; `line` numbers stay correct across skips.

**Interactive** (`cnquery run os -c '...'`):

```
cnquery run os -c 'user(name: "root").knownHosts.list { line host type isHashed }'
cnquery run os -c 'knownhosts(path: "/etc/ssh/ssh_known_hosts").list { host type }'
cnquery run os -c 'users.all(knownHosts.all(isHashed))'
```

**Content checks** (`content/`):

```yaml
# No weak RSA host key is trusted for a privileged account.
mql: user(name: "root").knownHosts.all(type != "ssh-rsa")
```
