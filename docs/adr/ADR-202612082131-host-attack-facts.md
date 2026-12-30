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
| `privatekey.fingerprint()`, `authorizedkeys.entry.fingerprint()` | `string`: `SHA256:<base64>`, as `ssh-keygen -lf` prints it | from the public key; without one, an error, never `""` |
| `user.cloudCredentials()` | `[]user.cloudCredential{kind, file, name, keyId, principal, account, tenant, roleArn, server, hasSecret, expiresAt}` | `kind` is one of `aws-shared`, `aws-sso-cache`, `gcloud-adc`, `azure-cli`, `kubeconfig`, `docker-config`. **No secret value is read into any field**; an unreadable file is a `Forbidden` error, not an empty list |
| `file.writableBy()`, `file.writableByGroups()`, `file.writableByOthers()`, `file.readableBy()`, `file.readableByOthers()` | `[]user`, `[]group`, `bool`, `[]user`, `bool` | from mode, owner, group, POSIX ACLs and every directory above the file |
| `crontab.entry.commandFiles()`, `systemd.unit.execFiles()` | `[]file`, `[]file` | every file the entry runs that the entry itself determines |
| `docker.daemon.sockets()`, `containerd.socket()`, `crio.socket()` | `[]file`, `file`, `file` | the unix sockets the daemon listens on |
| `cloudInstance.imdsReachable()`, `imdsTokenRequired()`, `imdsVersions()` | `bool`, `bool`, `[]string` | probed from the host with two requests to index paths. It reads no credential path |

`.lr.versions` entries go at the next patch version of the os provider
(`14.62.1` while `providers/os/config/config.go` says `14.62.0`; re-read
`Version` at merge).

Three rules hold for every field:

- **Unread is never false.** A field that cannot be read returns a structured
  error (ADR 046: not found, forbidden, malformed data, not applicable), never
  `false`, `""` or an empty list. A consumer must be able to tell "no credential
  files" from "home directory not readable".
- **Absent is null.** A value the target does not state is null, with one
  encoding for every kind of entry.
- **A list that cannot be complete says so.** Where a list is a lower bound, or
  covers only the accounts the host knows, its description says that, and a
  second field answers the part the list cannot (`writableByOthers`).

### 1. Process, package, service

- `process.package()` uses the owner resolution `binary.package` already has
  (`runningbinaries.LinuxOwners` and the Windows Installer lookup behind
  `(*mqlRunningBinaries).resolveOwners`).
  - It is null (state set) when no installed package owns the executable: an
    unpackaged binary, a kernel thread, a process started from memory with no
    file behind it, and a process in a container, whose files belong to the
    container image.
  - It is an error when the answer is not known: forbidden when the scanning
    user may not read the executable, not found when the process exited.
  - A process that still runs a file deleted or replaced on disk, as after an
    upgrade without a restart, is a not-found error. The package that owns the
    path owns the new file, so naming it would tie the running code to a
    version it is not.
- `package.processes()` is the reverse, built from one pass over
  `runningBinaries`, never one lookup per package. It is an empty list for a
  package with no running process, and leaves out a process running a replaced
  file.
- `service.processes()` lists the processes of the service: on systemd every
  process in the unit's control group, including the groups below it (a unit
  with `Delegate=` keeps its processes there); on launchd the job's process. It
  is not applicable on Windows and on service managers without a process list,
  never an empty list.

### 2. Fingerprints

The value is `SHA256:` plus the unpadded base64 of the SHA-256 of the public key
in SSH wire format, the same string `ssh-keygen -lf` prints and
`sshd.config.hostKey.fingerprint` already uses.

- `privatekey.fingerprint()` takes the public key from the private key file
  wherever the format holds it in the clear: an unencrypted key, the header of
  an OpenSSH-format key, the public lines of a PuTTY key. A key type the SSH
  library does not decode is hashed as it stands, so both fields agree on it.
- **The `.pub` file beside the key answers only for an encrypted PEM or PKCS#8
  key**, the two formats that hide the public key, and only when it is a regular
  file and not a symbolic link. A file that yields no key for any other reason
  (empty, truncated, not a key) is a malformed-data error: answering it from the
  sibling would let a stray or planted `.pub` name a key the file does not hold.
- An encrypted PEM key with no `.pub` file is a not-found error. A valid key
  with no SSH key type (P-224) or an encoding that is not read is not
  applicable.
- `authorizedkeys.entry.fingerprint()` is computed from the entry's key. For a
  certificate it is the certified key's fingerprint, as `ssh-keygen -lf` prints
  it. For a `cert-authority` entry it is the authority's key; `options` says so.
  An entry whose key does not decode is a malformed-data error.

### 3. Credential files

One private resource, `user.cloudCredential`, one entry per profile, context,
identity or registry found. Each field means one thing for every kind.

| Field | Type | Content |
|---|---|---|
| `kind` | `string` | one of the six values above |
| `file` | `file` | the file the entry was read from |
| `name` | `string` | the name the entry is listed under in its file: the AWS profile, the kubeconfig context, the Docker registry |
| `keyId` | `string` | an AWS access key id (`AKIA...`, `ASIA...`) |
| `principal` | `string` | the identity the credential authenticates as: a service account email, an Azure user or service principal, a kubeconfig user |
| `account` | `string` | the cloud account the file states: an AWS SSO account, an Azure subscription, a gcloud project |
| `tenant` | `string` | the Azure tenant |
| `roleArn` | `string` | the `role_arn` of an AWS profile that assumes a role |
| `server` | `string` | a kubeconfig cluster URL, a registry host, or an SSO start URL |
| `hasSecret` | `bool` | whether the entry holds a secret, or names a file that holds one (a kubeconfig `tokenFile`, an AWS `web_identity_token_file`). False when the credential comes from a program or a sign-in: a credential helper, an exec plugin, a `credential_process`, an SSO profile, a role assumed from another profile |
| `expiresAt` | `time` | end of the time the stored credential can be used, when the file states one |

A field the file does not state is null.

- **Files read**, relative to the user's home: `.aws/credentials`,
  `.aws/config`, `.aws/sso/cache/*.json`,
  `.config/gcloud/application_default_credentials.json` and
  `.config/gcloud/legacy_credentials/*/adc.json`, `.azure/azureProfile.json`
  with `.azure/msal_token_cache.json` and
  `.azure/service_principal_entries.json`, `.kube/config`,
  `.docker/config.json`. Nothing else is searched. A home of `/` is read like
  any other.
- **`roleArn` is a raw string identity field, not a typed accessor.** The
  provider rule is to model a reference to another resource as a typed accessor
  (`iamRole() aws.iam.role`). That rule assumes the accessor can resolve the
  reference through the same connection. Here it cannot: a host scan runs over a
  local, SSH or container connection and never holds an aws connection, and the
  role lives in the AWS account the ARN names, which may not be scanned at all.
  An `iamRole()` accessor would be null on every host. So `roleArn` is a string,
  it is not deprecated later in favor of an accessor, and the os provider takes
  no dependency on the aws schema. Its description says that it identifies an
  IAM role in the account the ARN names and that a consumer joins it on
  `aws.iam.role.arn`.
- **No secret in an identifier either.** User information, query and fragment
  are removed from a URL before it becomes `server` or a registry name. A
  `role_arn` that is not a role ARN, an account or tenant of another shape, and
  a name over 128 bytes are dropped.
- **Bounds and errors.** A file that exists and cannot be read is a `Forbidden`
  error for the whole list (through `classifyFsError`). A missing file
  contributes no entry. A file larger than 1 MiB, or one that does not parse, is
  one entry with `kind` and `file` set and every other field a malformed-data
  error, so the other files are still listed. A Docker `auth` value is never
  decoded, because it contains the password. An encrypted Azure token cache is
  never opened; `hasSecret` is a forbidden error on the entries it would decide.
- **The `__id`** is the file path, the kind and the entry's name. It is not
  exposed as a field.

### 4. Writability and readability

These answer for POSIX systems.

- A user is in `writableBy` when the user can change the file's content or
  replace the file: write permission on the file with search permission on every
  directory above it, or write and search permission on any directory above it.
  A directory with the sticky bit only counts for the owner of the directory or
  of the entry. For a symbolic link, the link's own path and the target's path
  both count.
- `readableBy` is read permission on the file and search permission on every
  directory above it.
- uid 0 is never listed: it can always write.
- **A list of local users cannot say "everyone".** `writableBy` and `readableBy`
  list the users the host knows. An empty list means no listed local user, not
  nobody. `writableByOthers` and `readableByOthers` say whether an account that
  matches no user or group entry on the path has the access, which then includes
  accounts from a directory service.
- `writableByGroups` lists the groups whose membership gives the access, whether
  the group grants the write or only the search permission on a directory above.
  A group the host's group list does not hold is returned by its gid with no
  name, never dropped.
- POSIX ACL entries count. The os provider has no POSIX ACL reader today
  (`file.acl` is the Windows ACL); one is added for these fields and is shared
  with any later field that exposes POSIX ACLs. When the reader cannot say
  whether a file has an ACL, the fields return an error. They never answer
  from the mode bits alone in that case.
- The fields need a connection that runs commands. On container images,
  snapshots and Windows they are not applicable; `file.acl` answers on Windows.
- For a path that does not exist, `writableBy` lists who can create it and the
  readable fields are null.
- Not modeled, and said so in the field documentation: capabilities, mandatory
  access control, immutable attributes and read-only mounts.

### 5. Files that cron and systemd run

Both fields are lists and mean the same thing: every file the entry executes
that the entry itself determines. A single file cannot describe `a | b`, and
reporting only the first word of `flock /lock /opt/job.sh` would name a
root-owned system binary where the job runs a script.

- Every command of the line is read: the commands joined by `;`, `&&`, `||` and
  `|` in a cron entry, and every `ExecStart`, `ExecStartPre`, `ExecStartPost`,
  `ExecCondition`, `ExecReload`, `ExecStop` and `ExecStopPost` line of a unit,
  after removing the prefix characters.
- Where the program is a known wrapper or interpreter, what it runs is listed
  too: `env`, `nice`, `ionice`, `nohup`, `timeout`, `chronic`, `setsid`,
  `systemd-cat`, `flock`, `sudo`, `su -c`; a shell with a script or `-c`;
  `python`, `perl`, `ruby`, `php`, `node` with a script; a sourced file; the
  directory of `run-parts`.
- A bare name is listed in the first directory that has it: of the crontab's
  `PATH` (`/usr/bin:/bin` when it sets none), or of the unit's `ExecSearchPath`
  or the default search path.
- **The list is a lower bound and nothing is guessed.** A variable, a
  substitution, a glob, a relative path, a shell builtin, an option that is not
  recognized, and a bare name found in no search directory add nothing.
- An absolute path is returned whether or not the file exists: a missing file in
  a writable directory can be created.
- Unit files are read with the unit parser the provider already has, from the
  fragment and drop-ins systemd reports.

### 6. Runtime sockets

Only unix sockets are files, and a path that holds another kind of file is left
out. Each socket is returned once, under its path with symbolic links resolved.

- `docker.daemon.sockets()` returns the sockets at the `unix://` entries of
  `hosts`, and for an `fd://` entry the sockets of every systemd socket unit
  that activates `docker.service`. Such a socket is listed while dockerd is
  stopped too: systemd holds it open and starts dockerd on the first connection.
  Without a running dockerd, `hosts` comes from the configuration file, else
  from the command line of `docker.service`. A rootless dockerd is not covered.
- `containerd.socket()` is the socket at `grpcAddress`.
- `crio.socket()` is the socket at the `--listen` flag of the running CRI-O,
  else the `listen` path of the API section of `configuration`, else
  `/var/run/crio/crio.sock`.

Each is null with the state set when the daemon is not installed. On Windows the
daemons listen on named pipes, so the list is empty and the single fields null.

### 7. IMDS probe

Three fields on `cloudInstance`, the resource `cloud.instance` returns:
`imdsReachable`, `imdsTokenRequired` and `imdsVersions`. They are not a resource
of their own: three scalars have no natural id, and the cloud is already
`cloud.provider`. On a host that is not on AWS they are null. Otherwise the host
sends, each with a 1 s timeout, through the connection (no `os/exec`):

1. `PUT /latest/api/token` with a 1 s token lifetime;
2. `GET /latest/meta-data/` with no token.

One probe feeds all three fields.

| Token | Index | `imdsReachable` | `imdsTokenRequired` | `imdsVersions` |
|---|---|---|---|---|
| 200 | 200 | true | false | `[v1, v2]` |
| 200 | 401 | true | true | `[v2]` |
| 4xx or no answer | 200 | true | false | `[v1]` |
| no answer | 401 | true | true | `[v2]` |
| 403 | 403 | true | null | `[]` |
| no answer | no answer | false | null | `[]` |

- The third row is what a container one hop past the hop limit observes: the
  token response does not arrive, tokenless requests are served. It is an
  exposure, so it is an answer and not an error.
- 403 on both is the documented answer of an endpoint that is turned off. This
  is to be verified on an instance.
- Any other pair is an error naming both status codes.
- A timeout or refused connection is `imdsReachable: false`, an observation and
  not an error. **It is what the account running the scan observes from the
  host's network namespace.** A firewall rule for one user or a container
  network can give another process a different answer, so false is not proof
  that nothing on the host reaches the endpoint.
- Windows, a host without curl, and a connection that cannot run a command on a
  host are not applicable.
- The tokenless request is counted by the instance's `MetadataNoToken` metric,
  once per scan.

## Security implications

- **Threat:** a resource that reads credential files could leak them. The parser
  for each credential format extracts only the listed fields, into a struct with
  no field that can hold a secret, and identifier fields are checked for their
  shape so a secret embedded in a URL or passed as a name does not reach one. A
  test serializes the resource from a fixture and asserts that the secret string
  occurs nowhere.
- **Data:** fingerprints and access-key ids are public identifiers. Paths and
  modes are metadata. `privatekey.pem` stays as it is, and the new fields never
  require it.
- **IMDS probe:** read-only and bounded by a short timeout. It does not request a
  credential path. Under IMDSv2 it obtains a session token for the probe only and
  discards it. Its tokenless request is counted by the instance's
  `MetadataNoToken` metric.
- **A wrong "safe" answer:** these fields back checks of the form "nobody can",
  so an empty list or a false that was not read is the failure to avoid. Hence
  the three rules under Decision, and the fields that say what a list cannot.
- **Residual risk:** knowing that a credential file exists, and its key id, is
  sensitive inventory. It is subject to the same access as any scan data.

## Performance implications

- **Expected cost:**
  - fingerprints: one hash per key;
  - credential files: a stat and a bounded parse of about ten paths per user;
  - `writableBy`: computed for the files a query asks about (typically those
    cron and systemd name), not the filesystem; each directory on a path is
    read once per scan;
  - `service.processes`: two commands for all services of a host;
  - IMDS probe: a check for curl and two requests with a 1 s timeout each, once per scan, only on EC2;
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
- `service.processes` on Windows, OpenRC and the BSDs is not applicable. Whether
  a consumer needs them is not known.
- Writability on container images and snapshots, which needs POSIX ACLs read
  without running a command, and on BusyBox without `getfacl` and the BSDs.
- A rootless dockerd's socket, and the IMDS probe on Windows and on hosts
  without curl.
- `binary.package` still names the on-disk owner for a process running a
  replaced file; `process.package` does not.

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

| Path | New or changed | What |
|---|---|---|
| `providers/os/resources/os.lr`, `os.lr.versions` | changed | every field above; new private resource `user.cloudCredential` |
| `providers/os/resources/os.lr.go` | generated | `SKIP_COMPILE=yes make providers/build/os` |
| `providers/os/resources/processes.go`, `packages.go`, `services.go`, `running_binaries.go`, `runningbinaries/linux.go` | changed | `process.package`, `package.processes`, `service.processes`; a pid-to-binary lookup over the list `runningBinaries` already builds, with the reason a process has no file to name |
| `providers/os/resources/services/systemd.go`, `launchd.go` | changed | `ControlGroup` in the batched `systemctl show`, the control group of every process, the job's process id |
| `providers/os/resources/privatekey.go`, `authorizedkeys.go` | changed | one fingerprint helper with the source order of rule 2, using `sshutil` and `golang.org/x/crypto/ssh` |
| `providers/os/resources/cloudcreds/` | new | pure parsers per format returning an entry struct with no field that can hold a secret |
| `providers/os/resources/user_cloud_credentials.go` | new | `user.cloudCredentials`: the paths under `home`, the 1 MiB bound, `classifyFsError` for refusals |
| `providers/os/resources/file_access.go` | new | the access computation over the ancestor chain and the POSIX ACL reader; the five `file` accessors |
| `providers/os/resources/exec_files.go`, `crontab.go`, `systemd_unit.go`, `services/systemd_exec.go` | new and changed | one resolver from a command line to the files it runs; `commandFiles`, `execFiles` |
| `providers/os/resources/docker_daemon.go`, `containerd.go`, `crio.go` | changed | `sockets`, `socket`, `socket`, from the existing `systemd.socket` data for socket activation |
| `providers/os/id/awsec2/probe.go` | new | the two probe requests through the connection |
| `providers/os/resources/cloud.go` | changed | `cloudInstance.imdsReachable`, `imdsTokenRequired`, `imdsVersions` |

`go mod tidy` runs at the repository root (the os provider builds from the root
module). No new dependency. No permission manifest changes.

One PR per group, independent of each other, each with its tests and its
`.lr.versions` lines: (A) process, package, service; (B) fingerprints;
(C) credential files; (D) writability and readability; (E) cron and systemd
files, which uses D only in queries; (F) runtime sockets; (G) IMDS probe.

### Tests

Each test is in the `_test.go` named after its source file, labelled
`// Measured: <target, version, date>` or `// Synthetic: <behaviour>`.

- **A:** a process of a packaged binary returns that package (measured, package
  names read with `dpkg -S`); a binary owned by no package, a kernel thread, a
  process started from memory and a container process return null; a process
  running a replaced file is not found; a unit that keeps its processes in
  groups below its own lists them (measured on systemd); a service on a manager
  that is not read is not applicable.
- **B:** for an RSA, an ECDSA and an Ed25519 key the fingerprint equals the
  string `ssh-keygen -lf` printed for the same file (measured, with the tool
  version); an encrypted OpenSSH-format key gives the same fingerprint as its
  `.pub`; an encrypted PEM key with no `.pub` is not found; an empty or
  truncated file beside an unrelated `.pub` is malformed data, not that
  fingerprint; a symlinked `.pub` is not followed; a key type the library does
  not decode gives one value on both fields.
- **C:** per kind, a fixture gives the expected entries; for every fixture, the
  secret strings in it occur nowhere in the JSON of the returned entries,
  including one placed in a URL's user information and one passed as a role
  argument; indented keys in an AWS file are read (measured against the AWS
  CLI); a profile with `role_arn` and `source_profile` has `hasSecret == false`
  and its `roleArn`; a mode-000 file gives `Forbidden` and no partial list; a
  home with none of the files gives an empty list; a 2 MiB file gives one
  malformed-data entry. Fixtures written by the vendor CLIs are still to add.
- **D:** a table over mode, owner, group, ACL entries and ancestors (a
  `0644 root:root` file in a `0777` directory is writable by every user; with
  the sticky bit it is not; a `0666 root:root` file with no local user sets
  `writableByOthers`; a `0660 root:docker` socket lists `docker` in
  `writableByGroups`; a group that only gives search on a directory above is
  listed; a gid the host does not know is returned; an ACL mask `r--` removes
  the group's write; an unknown ACL state returns an error; uid 0 is never
  listed), with rows repeated on a Linux host using `sudo -u <user> test -w
  <path>` as the independent reading.
- **E:** `bash /opt/x/backup.sh` gives the shell and the script;
  `flock -n /lock /opt/job.sh` gives both; `cat x | /opt/y` gives both;
  `FOO=1 nice -n 5 backup` with `PATH=/opt/bin` gives `/opt/bin/backup`; a
  variable or an unknown option adds nothing; `-/usr/bin/foo` in a unit gives
  `/usr/bin/foo`; `ExecStartPre` and `ExecStart` both appear, in file order; a
  comment ending in a backslash does not take the next line.
- **F:** `hosts` with one `unix://` and one `tcp://` entry gives one file; a
  stopped dockerd with a socket unit that activates it gives that unit's socket;
  a regular file at the path is left out; no daemon gives null.
- **G:** every pair of the table above; the probe never requests a path under
  `iam/`; real curl against an `httptest` server; a non-AWS host returns null.

### Verification

```
go test ./providers/os/resources/... ./providers/os/id/awsec2/ -count=1
make providers/build/os && make providers/install/os
mql run local -c 'ports.listening { port process { executable package { name version } } }'
mql run local -c 'users.where(uid >= 1000) { name sshkeys { fingerprint encrypted } cloudCredentials { kind name keyId roleArn hasSecret } }'
mql run local -c 'crontab.entries { command commandFiles { path writableByOthers writableBy { name } } }'
mql run local -c 'docker.daemon.sockets { path writableByOthers writableByGroups { name gid } }'
mql run local -c 'cloud.instance { imdsReachable imdsTokenRequired imdsVersions }'
```

None of these has been run against a built provider yet. On an EC2 Linux test
instance, once with `httpTokens` optional, once required and once with the
endpoint disabled, the probe reads `[v1, v2]`, `[v2]` and `[]`. As an
unprivileged user, `cloudCredentials` of another user returns a `Forbidden`
error, not `[]`. A `--record` recording searched for the fixture secret has
zero matches.

## References

- `providers/os/resources/os.lr` (`port`, `process`, `runningBinaries`,
  `binary`, `privatekey`, `authorizedkeys.entry`, `crontab.entry`,
  `systemd.unit`, `docker.daemon`, `containerd`, `crio`, `cloud`,
  `cloudInstance`)
- `providers/aws/resources/aws.lr` (EC2 instance metadata options)
- ADR 046, structured provider errors
- OpenSSH `ssh-keygen(1)` fingerprint format
