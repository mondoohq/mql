# ADR-202612231953: Hosts, services, protocols and resolver configuration

- **Status:** Proposed
- **Date:** 2026-12-23
- **Deciders:** TBD
- **Consulted / Informed:** owners of the os provider

## Context

The C library's name resolution on Unix reads four files:

| file | format | answers |
|---|---|---|
| `/etc/hosts` | hosts(5) | which address a name resolves to before DNS is asked |
| `/etc/resolv.conf` | resolv.conf(5) | which DNS servers are asked, with which search domains and options |
| `/etc/services` | services(5) | which port a service name means |
| `/etc/protocols` | protocols(5) | which IP protocol number a protocol name means |

The first two are security-relevant. An entry in the hosts file redirects a
name silently: malware points update or security-vendor domains at
`0.0.0.0` or at its own server, and administrators block names the same way.
The resolver configuration decides who sees every DNS query the host makes.
The other two are reference tables that tools resolve names through; they
matter less on their own, but a check that turns a service name into a port
needs them.

The os provider has `systemd.resolved`, which reports systemd-resolved's own
settings, and `network.routes`, `network.interfaces` and `network.neighbors`.
Nothing reads these four files except `file(...).content`, which leaves every
check to parse them itself.

The files are present but not always where expected. Measured on 2026-12-23:

| target | hosts | resolv.conf | services | protocols |
|---|---|---|---|---|
| Ubuntu 24.04 host (netbase 6.4) | yes | yes | yes | yes |
| alpine:3.20 image | yes | no | yes | yes |
| debian:12 image | no | yes | no | no |
| a running container of either | written by Docker | written by Docker | as the image | as the image |

## Decision

Add four fields to `network`, each returning a private resource:

```
network.hosts       []networkHost      address, name, aliases      + file
network.services    []networkService   name, port, protocol, aliases + file
network.protocols   []networkProtocol  name, number, aliases      + file
network.resolver    networkResolver    nameservers, searchDomains,
                                       options, sortlist          + file
```

1. **Parse what the resolver uses.** The parsers live in a small package,
   `providers/os/resources/netdb`, and follow the man pages and glibc. A line
   the resolver skips is skipped: a hosts line whose first field is not an
   address, a services line without `port/protocol` or with a port above
   65535, a protocols line without a number. The result is the table that
   resolves, which was checked against `getent` on the Ubuntu host: all 318
   services (with aliases) and all 57 protocols agree.
2. **resolv.conf follows its own rules.** `search` and `domain` replace each
   other and the last wins; `domain` takes one name; `options` lines
   accumulate, later keywords overriding earlier ones; a comment starts only
   at the beginning of a line. All nameservers are listed, though the C
   libraries query at most the first three, so a check can still see a fourth
   that has no effect.
3. **A missing file is not an error, an unreadable one is.** A missing hosts,
   services or protocols file gives an empty list, which is what the
   resolver then has. A missing resolv.conf makes `resolver` null. A file
   that exists but cannot be read is a `Forbidden` error (ADR 046), never an
   empty list.
4. **Files, not commands.** The files are read through the asset's
   filesystem, so the fields answer on running hosts, running containers,
   container images and mounted disks. On a running container the files are
   the ones Docker wrote, which is what the container resolves with.
5. **Linux and Unix only for now.** Windows keeps `hosts`, `services` and
   `protocol` under `System32\drivers\etc`, in the same formats. No Windows
   target was available to verify the paths and the encoding, so the fields
   are null on Windows until that is done.
6. **No new top-level resource.** The resources are private and reached from
   `network`, as `networkRoutes` is. The existing `services` resource (system
   services) keeps its name.

`networkHost.address` uses the `ip` type, which has no zone: `fe80::1%eth0` keeps
the address and drops the zone. Nameservers stay strings, because there the
zone decides which interface is used.

## Security implications

- The fields expose the contents of world-readable configuration files. They
  carry no secrets.
- Refusals are errors, so a check such as
  `network.hosts.none(name == "updates.example.com")` cannot pass on a host
  whose file the scan could not read.
- Parsing is line-based with a 1 MiB line limit; a hostile file can at worst
  produce a long list.

## Performance implications

One file read per field per scan, on first use. The largest file, the
services file, is about 13 KB and 318 entries.

## Consequences

### Positive

- Hosts-file redirection, DNS server and search-domain policy become
  checkable without hand-written parsing.
- The same fields work on hosts, containers and images.

### Negative

- Windows is not covered yet.
- The resolver field shows what the C library reads. Programs that bypass it
  (Go's pure resolver reads the same file; browsers with DNS over HTTPS do
  not) may resolve differently, and systemd-resolved's upstream servers are in
  `systemd.resolved`, not here.
- `nsswitch.conf`, which decides whether the hosts file is consulted at all,
  is not read.

### Follow-up

- Windows `drivers\etc` files, once verified on a Windows host.
- `nsswitch.conf`.

## Alternatives considered

### Option A - Top-level resources (`hosts`, `protocols`, ...)

Shorter queries, but `services` is taken by system services, and every new
top-level name needs a root alias. Grouping them under `network`, beside
routes and interfaces, avoids both.

### Option B - Keep every line, including those the resolver skips

Shows a malformed line instead of hiding it. Rejected: a check reads this as
"names that resolve", and a skipped line does not resolve. The raw file
stays available through `file.content`.

### Option C - Empty lists for unreadable files

Simpler, and what reading a missing file looks like. Rejected because it
turns "could not read" into "nothing configured", the silent pass ADR 046
removes.

## References

- hosts(5), services(5), protocols(5), resolv.conf(5)
- ADR 046: errors as kinds
- `providers/os/resources/netdb/netdb.go`
- `providers/os/resources/network_files.go`
