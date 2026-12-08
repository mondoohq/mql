# ADR-202612082131: Host attack facts in the os provider: process to package, key fingerprints, credential-file metadata, writability, runtime sockets and IMDS

## Status

Proposed. Date: 2026-12-08. Deciders: os provider owners. Consulted: aws provider owners.

## Context

The os provider already reads most of what an attacker needs on a host:

- listening ports with their process and user (`port`, `ports.listening`);
- running binaries with their package and processes (`runningBinaries`, `binary`);
- sudoers;
- SUID bits, cron entries and systemd units;
- users' private keys (`privatekey`) and `authorized_keys` entries
  (`authorizedkeys.entry`).

Six facts are missing, or only reachable with a join each consumer must
re-implement:

1. **No accessor leads from a process, a package or a service to the others.**
   `binary.package` and `binary.processes` exist, but only under
   `runningBinaries`. A consumer that starts at `port.process` joins
   `process.executable` to `runningBinaries.path` by hand.
2. **Keys cannot be matched across hosts.** `privatekey` exposes `pem`,
   `publicKeyAlgorithm` and `publicKeyBits`. `authorizedkeys.entry` exposes the
   key text. Neither exposes a fingerprint. Matching by `pem` would mean reading
   private key material.
3. **Cloud credential files are not modeled.** grep of
   `providers/os/resources` found no resource for `~/.aws/credentials`, gcloud
   application-default credentials, Azure CLI tokens, user kubeconfigs or Docker
   `config.json`.
4. **Who can modify what root executes is not answered.** `file.permissions`
   gives mode bits, but "user *u* can replace this cron script", which includes
   the parent directories and group membership, is not a field.
5. **Container-runtime socket permissions** are reachable only through `file()`
   on a guessed path.
6. **The host cannot say whether it reaches the instance metadata service.** The
   aws provider reports the configured options (`httpTokens`,
   `httpPutResponseHopLimit` on the EC2 instance metadata options), not what the
   host observes.

## Decision

Add these accessors. Each one follows the provider rules: `.lr` doc-comments in
the title-and-description shape, `.lr.versions` entries, and unit tests labelled
measured or synthetic.

| Accessor | Returns | Rule |
|---|---|---|
| `process.package()`, `package.processes()`, `service.processes()` | `package`, `[]process`, `[]process` | resolved by the executable path against the package file lists the provider already reads |
| `privatekey.fingerprint()`, `authorizedkeys.entry.fingerprint()` | `string`: `SHA256:<base64>`, as `ssh-keygen -lf` prints it | from the public key; without one, a not-found error, never `""` |
| `user.cloudCredentials()` | `[]user.cloudCredential{kind, file, profile, keyId, principal, roleArn, server, context, hasSecret, expiresAt}` | `kind` is one of `aws-shared`, `aws-sso-cache`, `gcloud-adc`, `azure-cli`, `kubeconfig`, `docker-config`. **No secret value is read into any field**; an unreadable file is a `Forbidden` error, not an empty list |
| `file.writableBy()`, `file.writableByGroups()`, `file.readableBy()` | `[]user`, `[]group`, `[]user` | from mode, owner, group, POSIX ACLs and every directory above the file |
| `crontab.entry.commandFile()`, `systemd.unit.execFiles()` | `file`, `[]file` | the files those entries run |
| `docker.daemon.sockets()`, `containerd.socket()`, `crio.socket()` | `[]file`, `file`, `file` | the unix sockets the daemon listens on |
| `cloudInstance.imds()` | `cloudInstance.imdsProbe{provider, reachable, tokenRequired, version}` | probed from the host with two requests to index paths. It reads no credential path |

`.lr.versions` entries go at the next patch version of the os provider
(`14.62.1` while `providers/os/config/config.go` says `14.62.0`; re-read
`Version` at merge). A field that cannot be read returns a structured error
(ADR 046: not found, forbidden, malformed data), never `false` or an empty
value. A consumer must be able to tell "no credential files" from "home
directory not readable".

### 1. Process, package, service

- `process.package()` uses the owner resolution `binary.package` already has
  (`runningbinaries.LinuxOwners` and the Windows Installer lookup behind
  `(*mqlRunningBinaries).resolveOwners`). It is null (state set) when no package
  owns the executable, and an error when the asset has a package manager whose
  file database cannot be read. A process in a container is null: the
  container's own package database owns its files.
- `package.processes()` is the reverse, built from one pass over
  `runningBinaries`, never one lookup per package. It is an empty list for a
  package with no running process.
- `service.processes()` lists the processes of the service: the unit's control
  group on systemd, the job's process on launchd, the service's process on
  Windows. On a service manager without a process list it is an error naming the
  manager, never an empty list.

### 2. Fingerprints

The value is `SHA256:` plus the unpadded base64 of the SHA-256 of the public key
in SSH wire format, the same string `ssh-keygen -lf` prints and
`sshd.config.hostKey.fingerprint` already uses.

- `privatekey.fingerprint()` takes the public key from, in order: the private
  key file itself (an unencrypted key, or the clear header of an encrypted
  OpenSSH-format key, which `inspectPrivateKey` already reads); the `.pub` file
  beside it. An encrypted PEM key with no `.pub` file is a not-found error. The
  key in the file wins over the sibling, because a stale or planted `.pub` file
  would name another key.
- `authorizedkeys.entry.fingerprint()` is computed from the entry's key. For a
  `cert-authority` entry it is the authority's key; `options` says so. An entry
  whose key does not decode is a malformed-data error.

### 3. Credential files

One private resource, `user.cloudCredential`, one entry per profile, account,
context or registry found.

| Field | Type | Content |
|---|---|---|
| `kind` | `string` | one of the six values above |
| `file` | `file` | the file the entry was read from |
| `profile` | `string` | AWS profile name; empty for other kinds |
| `keyId` | `string` | an AWS access key id (`AKIA...`, `ASIA...`); null for other kinds |
| `principal` | `string` | the public name of the account the credential is for: a service account email, a signed-in user name, a kubeconfig user. Null when the file names none |
| `roleArn` | `string` | the `role_arn` of an AWS profile that assumes a role; null otherwise |
| `server` | `string` | a kubeconfig cluster URL, a registry host, or an SSO start URL; null otherwise |
| `context` | `string` | a kubeconfig context name; null otherwise |
| `hasSecret` | `bool` | whether the entry holds a secret, token or refresh token in the file (false for a profile that only names a role and a source profile, or an external credential helper) |
| `expiresAt` | `time` | expiry of a cached token when the file states one; null otherwise |

- **Files read**, relative to the user's home: `.aws/credentials`,
  `.aws/config`, `.aws/sso/cache/*.json`,
  `.config/gcloud/application_default_credentials.json`,
  `.azure/msal_token_cache.json` with `.azure/azureProfile.json`,
  `.kube/config`, `.docker/config.json`. Nothing else is searched.
- **`roleArn` is a raw string identity field, not a typed accessor.** The
  provider rule is to model a reference to another resource as a typed accessor
  (`iamRole() aws.iam.role`). That rule assumes the accessor can resolve the
  reference through the same connection. Here it cannot: a host scan runs over a
  local, SSH or container connection and never holds an aws connection, and the
  role lives in the AWS account the ARN names, which may not be scanned at all.
  An `iamRole()` accessor would be null on every host. So `roleArn` is a string,
  it is not deprecated later in favor of an accessor, and the os provider takes
  no dependency on the aws schema. The value is the `role_arn` exactly as the
  file states it. Its description says that it identifies an IAM role in the
  account the ARN names and that a consumer joins it on `aws.iam.role.arn`.
- **Bounds and errors.** A file larger than 1 MiB is a malformed-data error, as
  is one that does not parse. A file that exists and cannot be read is a
  `Forbidden` error for the whole list (through `classifyFsError`). A missing
  file contributes no entry. A Docker `auth` value is never decoded, because it
  contains the password.
- **The `__id`** is the file path, the kind and the profile, context or
  registry name. It is not exposed as a field.

### 4. Writability and readability

These answer for local accounts on POSIX systems.

- A user is in `writableBy` when the user can change the file's content or
  replace the file: write permission on the file with search permission on every
  directory above it, or write and search permission on any directory above it.
  A directory with the sticky bit only counts for the owner of the directory or
  of the entry. For a symbolic link, the link's own path and the target's path
  both count.
- `readableBy` is read permission on the file and search permission on every
  directory above it.
- uid 0 is never listed: it can always write.
- `writableByGroups` lists the groups whose membership alone gives the access,
  so a consumer can apply it to accounts from a directory service that the
  host's user list does not hold.
- POSIX ACL entries count. The os provider has no POSIX ACL reader today
  (`file.acl` is the Windows ACL); one is added for these fields and is shared
  with any later field that exposes POSIX ACLs. When the reader cannot say
  whether a file has an ACL, the three fields return an error. They never answer
  from the mode bits alone in that case.
- On Windows the three fields are null with the state set. `file.acl` answers
  there.
- Not modeled, and said so in the field documentation: capabilities, mandatory
  access control, immutable attributes and read-only mounts.

### 5. Files that cron and systemd run

- `crontab.entry.commandFile()` reads the first simple command of the entry (up
  to `;`, `&&`, `||` or `|`), skips leading `NAME=value` words and the wrappers
  `env`, `nice`, `ionice`, `nohup` and `timeout`, and resolves a bare name
  against the crontab's `PATH`, or `/usr/bin:/bin` when it sets none. When the
  command is a shell or script interpreter followed by an absolute path, the
  result is that script. `sh -c '...'` and anything else that names no file is
  null with the state set.
- `systemd.unit.execFiles()` applies the same rule to every `ExecStart`,
  `ExecStartPre`, `ExecStartPost`, `ExecCondition`, `ExecReload`, `ExecStop` and
  `ExecStopPost` line, after removing the prefix characters. It is an empty list
  for a unit with no such line.
- A named file that does not exist is still returned: a missing file in a
  writable directory can be created.

### 6. Runtime sockets

Only unix sockets are files. `docker.daemon.sockets()` returns the `unix://`
entries of `hosts`, or `/var/run/docker.sock` when `hosts` is empty and the
daemon runs. `containerd.socket()` is the file at `grpcAddress`.
`crio.socket()` is the `listen` path of the API section of `configuration`, or
`/var/run/crio/crio.sock`. Each is null with the state set when the daemon is
not installed.

### 7. IMDS probe

`imds()` is on `cloudInstance`, the resource `cloud.instance` returns. On a host
whose `cloud.provider` is not `aws` it is null with the state set. Otherwise the
host sends, each with a 1 s timeout, through the existing command client in
`providers/os/id/awsec2` (no `os/exec`):

1. `PUT /latest/api/token` with a 1 s token lifetime;
2. `GET /latest/meta-data/` with no token.

| Field | Value |
|---|---|
| `provider` | `aws` |
| `reachable` | either request got an HTTP answer |
| `tokenRequired` | the GET without a token answered 401 |
| `version` | `v2` when a token is required, `v1+v2` when both requests succeed, `v1` when only the GET succeeds, empty when unreachable |

A timeout or refused connection is `reachable: false`, an observation and not an
error. A connection that cannot run a command on the host is an error. The probe
says what the host itself reaches; whether a container on the host reaches the
service depends on the hop limit, which the aws provider reports.

## Security implications

- **Threat:** a resource that reads credential files could leak them. The parser
  for each credential format extracts only the listed fields, into a struct with
  no field that can hold a secret. A test serializes the resource from a fixture
  and asserts that the secret string occurs nowhere.
- **Data:** fingerprints and access-key ids are public identifiers. Paths and
  modes are metadata. `privatekey.pem` stays as it is, and the new fields never
  require it.
- **IMDS probe:** read-only and bounded by a short timeout. It does not request a
  credential path. Under IMDSv2 it obtains a session token for the probe only and
  discards it.
- **Residual risk:** knowing that a credential file exists, and its key id, is
  sensitive inventory. It is subject to the same access as any scan data.

## Performance implications

- **Expected cost:**
  - fingerprints: one hash per key;
  - credential files: a stat and a bounded parse of at most seven files per user;
  - `writableBy`: computed for the files a query asks about (typically those
    cron and systemd name), not the filesystem;
  - IMDS probe: two requests with a 1 s timeout each, once per scan, only on EC2;
  - `package.processes`: one pass over the running binaries, shared by every
    package.
- **Scale:** proportional to users and units on a host, typically tens.
- **Regression budget:** under 1 s added to a full os scan on a typical server.
  Not measured yet; to be measured on a host with 500 users before the
  credential-file and writability fields merge.

## Consequences

### Positive

- A host can be joined to other hosts by key trust, and to cloud identities by
  the keys and role ARNs it holds, without reading secrets.
- Policies get direct checks: "no user can modify a root cron job", "no
  unencrypted key trusted elsewhere".

### Negative

- Seven groups of accessors to maintain across Linux distributions.
- A query on the host cannot read the role's policies. That check runs on the
  AWS account's asset, joined on `roleArn`.
- Credential formats change. Each parser needs fixtures per tool version.

### Follow-up

- Windows saved credentials, Windows service binaries and unquoted service paths
  are separate decisions.
- GCP and Azure metadata probes beside the AWS one.
- A public key id for Google service-account key files.
- Session keys in `.aws/cli/cache`, gcloud's `credentials.db`, podman's
  `auth.json` and Windows credential stores are not covered.
- `service.processes` on OpenRC and the BSDs returns an error. Whether a
  consumer needs them is not known.

## Alternatives considered

- **Match keys by comparing key text in each consumer.** Rejected: the consumer
  would need the private key, or would re-implement OpenSSH's fingerprint
  encoding inconsistently.
- **Detect credential files with a generic secret scanner.** Rejected: a scanner
  reports secret values or their hashes and no structured identity (profile,
  role ARN, cluster URL), and it would move secret material.
- **A typed `iamRole() aws.iam.role` accessor in place of `roleArn`.** Rejected:
  a host scan has no aws connection to resolve it through, so it would be null
  on every host, and it would make the os provider depend on the aws schema.

## Implementation plan

Nothing was built or run for this ADR. Re-read against `main` at the time of
writing.

| Path | New or changed | What |
|---|---|---|
| `providers/os/resources/os.lr`, `os.lr.versions` | changed | every field above; new private resources `user.cloudCredential` and `cloudInstance.imdsProbe` |
| `providers/os/resources/os.lr.go` | generated | `./mqlr generate providers/os/resources/os.lr --dist providers/os/resources`; twice for a PR that adds an `Internal` struct |
| `providers/os/resources/processes.go`, `packages.go`, `services.go`, `running_binaries.go` | changed | `process.package`, `package.processes`, `service.processes`; a pid-to-binary lookup over the list `runningBinaries` already builds |
| `providers/os/resources/services/systemd.go`, `launchd.go`, `windows_scm.go` | changed | the unit's control-group process ids, the job's process id, the service's process id |
| `providers/os/resources/privatekey.go`, `authorizedkeys.go` | changed | one fingerprint helper with the source order of rule 2, using `ssh.FingerprintSHA256` from the dependency already used |
| `providers/os/resources/cloudcreds/` | new | pure parsers per format returning an entry struct with no field that can hold a secret |
| `providers/os/resources/user_cloud_credentials.go` | new | `user.cloudCredentials`: the paths under `home`, the 1 MiB bound, `classifyFsError` for refusals |
| `providers/os/resources/file_access.go` | new | the access computation over the ancestor chain and the POSIX ACL reader; the three `file` accessors |
| `providers/os/resources/crontab.go`, `systemd_unit.go`, `systemd_service_argv.go` | changed | the first-executable rule; `commandFile`, `execFiles` |
| `providers/os/resources/docker_daemon.go`, `containerd.go`, `crio.go` | changed | `sockets`, `socket`, `socket` |
| `providers/os/id/awsec2/probe.go` | new | the two probe requests through the existing command client |
| `providers/os/resources/cloud.go` | changed | `cloudInstance.imds` |

`go mod tidy` runs at the repository root (the os provider builds from the root
module). No new dependency is expected. No permission manifest changes.

One PR per group, independent of each other, each with its tests, its
`.lr.versions` lines and an interactive check: (A) process, package, service;
(B) fingerprints; (C) credential files; (D) writability and readability;
(E) cron and systemd files, which uses D only in queries; (F) runtime sockets;
(G) IMDS probe.

### Tests

Each test is in the `_test.go` named after its source file, labelled
`// Measured: <target, version, date>` or `// Synthetic: <behaviour>`.

- **A:** a process of a packaged binary returns that package (measured on a
  Debian and an RPM host, package names read with `dpkg -S` and `rpm -qf`); a
  binary under `/opt` owned by no package returns null, not an error; a host
  whose package file database is missing returns an error; `package.processes`
  for a package with no process is an empty list; a service on OpenRC returns an
  error naming the manager.
- **B:** for an RSA, an ECDSA and an Ed25519 key the fingerprint equals the
  string `ssh-keygen -lf` printed for the same file (measured, with the tool
  version); an encrypted OpenSSH-format key gives the same fingerprint as its
  `.pub`; an encrypted PEM key with no `.pub` is not found; a `.pub` that names
  another key loses to the key in the file; an `authorized_keys` line with
  broken base64 is malformed data.
- **C:** per kind, a fixture written by the vendor tool (tool and version in the
  comment) gives the expected entries; for every fixture, the secret strings in
  it occur nowhere in the JSON of the returned entries; a profile with
  `role_arn` and `source_profile` has `hasSecret == false` and its `roleArn`; a
  `credential_process` profile has `hasSecret == false`; a mode-000 file gives
  `Forbidden` and no partial list; a home with none of the files gives an empty
  list; a 2 MiB file gives malformed data.
- **D:** a synthetic table over mode, owner, group, ACL entries and ancestors (a
  `0644 root:root` file in a `0777` directory is writable by every user; with
  the sticky bit it is not; a `0660 root:docker` socket lists `docker` in
  `writableByGroups`; an ACL `user:app:rw-` adds `app`; an ACL mask `r--`
  removes the group's write; an unknown ACL state returns an error; uid 0 is
  never listed), with three rows repeated on a Linux host using
  `sudo -u <user> test -w <path>` as the independent reading.
- **E:** `bash /opt/x/backup.sh` gives the script, not `/bin/bash`;
  `FOO=1 nice -n 5 backup` with `PATH=/opt/bin` gives `/opt/bin/backup`;
  `sh -c 'a && b'` gives null; `-/usr/bin/foo` in a unit gives `/usr/bin/foo`;
  `ExecStartPre` and `ExecStart` both appear, in file order.
- **F:** `hosts` with one `unix://` and one `tcp://` entry gives one file; empty
  `hosts` with a running daemon gives the default path; no daemon gives null.
- **G:** against an `httptest` server: PUT 200 and GET 401 gives `v2`; both 200
  gives `v1+v2`; PUT 403 and GET 200 gives `v1`; both time out gives
  `reachable == false` and no error; the probe never requests a path under
  `iam/`; a non-AWS host returns null.

### Verification

```
go test ./providers/os/resources/... ./providers/os/id/awsec2/ -count=1
make providers/build/os && make providers/install/os
mql run local -c 'ports.listening { port process { executable package { name version } } }'
mql run local -c 'users.where(uid >= 1000) { name sshkeys { fingerprint encrypted } cloudCredentials { kind profile keyId roleArn hasSecret } }'
mql run local -c 'crontab.entries { command commandFile { path writableBy { name } } }'
mql run local -c 'docker.daemon.sockets { path permissions.string writableByGroups { name } }'
mql run local -c 'cloud.instance.imds { reachable tokenRequired version }'
```

On an EC2 Linux test instance, once with `httpTokens` optional and once
required, the probe reads `v1+v2` then `v2`. As an unprivileged user,
`cloudCredentials` of another user returns a `Forbidden` error, not `[]`. A
`--record` recording searched for the fixture secret has zero matches.

## References

- `providers/os/resources/os.lr` (`port`, `process`, `runningBinaries`,
  `binary`, `privatekey`, `authorizedkeys.entry`, `crontab.entry`,
  `systemd.unit`, `docker.daemon`, `containerd`, `crio`, `cloud`,
  `cloudInstance`)
- `providers/aws/resources/aws.lr` (EC2 instance metadata options)
- ADR 046, structured provider errors
- OpenSSH `ssh-keygen(1)` fingerprint format
