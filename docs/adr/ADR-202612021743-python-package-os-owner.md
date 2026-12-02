# ADR-202612021743: Telling operating system Python libraries from pip installs with package ownership

## Status

Proposed

## Context

`python.packages` lists every Python distribution it finds under the
site-packages directories of the asset. It does not say who installed them. A
library under `/usr/lib/python3/dist-packages` that the distribution built and
a library `pip` put under `/usr/local/lib` look the same: a name, a version, a
`purl` of type `pypi`.

They need different handling. A distribution backports security fixes into the
version it ships, so `requests 2.28.1` from a Debian package is not vulnerable
to what upstream fixed in 2.31, while the same version installed with `pip` is.
Matching upstream version ranges against an operating system package gives
false findings, and the fix for them is the distribution's own update, not a
`pip install`.

The question is "which operating system package owns this library", and the
package database answers it: rpm and dpkg both record the files of each
package, and a Python distribution's metadata directory (`X.dist-info`,
`X.egg-info`) is one of them.

## Decision

Add two fields to `python.package`:

```
// Operating system package that owns this Python package
osPackage() package
// Whether an operating system package owns this Python package
osOwned() bool
```

`osOwned` true means an operating system package owns the files. It says who
installed the library, not who maintains it (see Consequences). `osPackage` is the `package` resource the `packages` list holds for the owner,
resolved by name through the same cache `package(name)` uses. `osOwned` has
three states: `true` when a package owns the metadata, `false` when the
package database was read in full and nothing owns it, and null when the
database cannot say. `osPackage` is null in the last two. Vendor provenance
stays on `package.osProvided`, it is not copied.

### Ownership, not INSTALLER or RECORD

The `INSTALLER` file is not used. Distribution packages built with `pip`
carry `INSTALLER=pip`, so it reads as a pip install for packages the
distribution owns, and many distributions strip `RECORD`. Ownership of the
metadata path in the package database is the signal.

### An index owned by the package manager

One index per scan maps a Python metadata path to the set of owning package
names. It is built the first time a field needs it, once however many Python
packages ask, and it lives next to the manager's other lazy lookups
(`pkgSources`, `pkgUpdates`), not in the Python resource. It is built from the
package manager side, from the database to the paths, never by passing a list
of paths to a command. A manager implements `PythonOwnerResolver` to take part.

| connection | source | completeness |
|---|---|---|
| rpm, commands and `rpm` available | `{ rpm -qa --qf '[%{=NAME}\t%{FILENAMES}\n]'; echo "__mql_rpm_rc=$?"; } \| grep -E '\.(dist\|egg)-info(/\|$)\|^__mql_rpm_rc='`, one command | complete |
| dpkg, commands available | `dpkg -S '*.dist-info/METADATA' '*.egg-info/PKG-INFO' '*.egg-info'`, one command | complete |
| rpm, static (image, tar, snapshot, or no `rpm` binary) | the file name tables of the rpmdb read the package listing already does, filtered while iterating | complete |
| dpkg, static, or `dpkg` missing | `/var/lib/dpkg/info/<pkg>[:<arch>].list` of the packages that can ship Python metadata | partial |
| apk, pacman and others | none | unavailable |

Details that matter:

- The `=` in `%{=NAME}` is required. Without it rpm 4.14 and later exits 0,
  prints a handful of lines and writes "array iterator used with different
  sized arrays" to stderr. The pipe hides rpm's exit status, so the command
  prints it as a last line (`__mql_rpm_rc=<n>`, a POSIX `{ }` group, checked
  under dash and busybox) and the index requires `__mql_rpm_rc=0`. A missing or
  non-zero line (a killed rpm leaves truncated output), any stderr output, or an
  exit above 1 makes the index unavailable. `grep` also matches the status
  line, so an answer with no Python metadata is just that line: "no Python
  metadata is owned".
- The rpm output lists the metadata directory and each file in it. A path can
  have several owners (`python3-jwt` and `python3-jwt+crypto` both list the
  same dist-info), so the index keeps a set.
- `dpkg -S` exits 1 when one pattern matches nothing, with the other
  patterns' lines on stdout intact. Non-empty stdout is taken as the answer;
  empty stdout with exit 1 is "nothing owned"; any other failure falls back to
  the file lists. Any stderr line other than `dpkg-query: no path found
  matching pattern ...` downgrades the index to partial: on an image that
  stripped `/var/lib/dpkg/info/*.list`, dpkg prints `files list file for
  package 'x' missing; assuming package has no files` and leaves that package's
  owners out of stdout. Owners found stay found, a missing path reads null.
  The command lists the METADATA file of a dist-info, never the directory, so a
  dist-info directory lookup (a package whose METADATA is missing, read from the
  directory name) looks at its `METADATA` and `PKG-INFO` children, and when
  none is listed the answer is null, not false. Lines that are not `owners: /abs/path` (diversions) are
  skipped, and an owner's `:arch` qualifier is dropped to match the name the
  `packages` list uses. On the merged-usr releases measured, dpkg listed Python metadata under `/usr/...` only, with `/lib` a symlink.
- The static rpm read (a header whose file tables do not line up downgrades the
  index to partial) walks `DirNames`, `BaseNames` and `DirIndexes` of each
  package during the iteration `packages.list` already does and keeps the few
  hundred matching paths. It builds no list of all files and parses the
  database once, so a plain package listing pays a scan of each package's
  directory and base name tables and nothing more.
- The static dpkg read opens the file lists only of packages named `python*`,
  `pypy*` or `libpython*`, or whose `Depends` or `Pre-Depends` name a Python
  interpreter (`python3`, `python3:any (>= 3.9~)`, `python3.11`,
  `python3-minimal`, `python`, `python2`, `pypy3`, in any alternative of a
  `|`). The status parser records that as one boolean per package. Reading
  every list would cost a file per installed package. Images with no file
  lists (distroless `status.d`) yield an empty partial index.

### Lookup and the three states

A lookup tries the metadata file path the Python resource saw, the same path
with a symlinked top-level directory resolved (`/lib` to `/usr/lib` on
merged-usr systems, where dpkg has only the `/usr` form; the filesystem's link
reader when it has one, otherwise `/usr` prefixed to `/lib` and `/lib64`), and
the metadata directory that holds the file. Directory prefixes are resolved
once per scan on the index, one link read per distinct prefix, so a linked
`site-packages` directory resolves too where the connection's filesystem reads
links; where it cannot, only the `/lib` and `/lib64` heuristic applies and a
linked directory elsewhere stays unresolved, which on a complete index reads
false. Each of the three forms of
`python.package.file` hits: `X.dist-info/METADATA`, `X.egg-info/PKG-INFO` and
a single-file `X.egg-info`. A package read from a requirements or lock file
has no installed metadata and reads null.

- found: `osOwned` is true, and `osPackage` is the owner;
- not found in a complete index: `osOwned` is false;
- not found in a partial or unavailable index: both are null.

With several owners the owner without a `+extra` suffix is returned, then the
first by name: `python3-jwt` over `python3-jwt+crypto`.

## Measured

The two commands were run on container images of Oracle Linux 8 and 9,
AlmaLinux 10, Fedora, Amazon Linux 2 and 2023, openSUSE Leap 15.6, Photon OS 5,
Debian 12 and 13, and Ubuntu 22.04 and 24.04. On every image they returned the
same owners as `rpm -qf` or `dpkg -S` run for each Python metadata file. Run
time locally was 6 to 240 ms and the output 4 to 48 KB. The `%{=NAME}` form
worked on rpm 4.11.3, 4.14.3, 4.16.1.3, 4.19.1.1 and 6.1.0. On Debian and
Ubuntu images with 430 to 520 packages the dependency filter selected 121 to
163 file lists and missed no owner that `dpkg -S` found. Photon OS 5 ships
without the `rpm` binary, which is why the static rpmdb read is used whenever
the binary is missing, not only without commands.

## Security implications

The index only reads the package database and runs two fixed commands with no
caller-supplied text. No new connection capability or credential is needed.

## Performance implications

Nothing runs unless a query reads `osOwned` or `osPackage`, with one small
exception: a static rpm scan filters file names during the rpmdb iteration the
package listing already does, always. On a host whose managers have no
resolver (macOS, FreeBSD, Alpine, Arch) the fields answer null without listing
packages or running a command. Otherwise it is one
command per scan on a connection that runs commands (one process, against one
process per package for `rpm -qf` or `dpkg -S` per path). The static rpm read
adds a scan of each package's directory table to the listing the scan already
does. The static dpkg read opens the file lists of Python-related packages,
roughly 30% of the packages on the images measured. Cost over SSH was not
measured.

## Consequences

- Consumers can tell an OS-packaged Python library from a pip install and apply
  the distribution's update path.
- A file that pip overwrote inside an operating system package's dist-info
  still reads as owned.
- On a static scan of a dpkg system, a package that ships Python metadata
  without naming or depending on a Python interpreter is undetermined, not
  owned.
- `osOwned` true is ownership, not maintenance. A vendor's own deb or rpm that
  bundles Python libraries (an agent under `/opt/<product>/embedded/...`) owns
  them too and ships upstream versions without backports. A consumer applying
  distribution backport semantics must check `osPackage.osProvided` (and the
  package's source) first.
- Libraries put there by a package manager without a resolver (Homebrew on
  Linux, nix) read false, "not owned by the operating system package manager",
  on a host whose system manager has a complete index.
- apk and pacman systems read null until they implement `PythonOwnerResolver`.
  The interface takes the manager's own package list, so another manager adds
  one method and nothing else.

## Alternatives considered

- **`rpm -qf` or `dpkg -S` per metadata path.** One process per Python package,
  hundreds on a developer image, and each over SSH or `docker exec` is a round
  trip. The single listing returns the same owners.
- **Reading `INSTALLER`.** Unreliable, as above: distribution packages built
  with `pip` carry `pip`.
- **Reading every dpkg `.list` file on a static scan.** A file per installed
  package for an answer that concerns a fraction of them.
- **A field on the OS `package` listing its Python distributions.** The
  question is asked from the Python side, and the `packages` list would have to
  carry data most scans never read.
