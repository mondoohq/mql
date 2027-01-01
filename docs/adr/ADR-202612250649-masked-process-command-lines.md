# ADR-202612250649: Masked process command lines

- **Status:** Proposed
- **Date:** 2026-12-25
- **Deciders:** TBD
- **Consulted / Informed:** owners of the os provider

## Context

`process.command` returns the arguments of a process as they are, and
`process.flags` returns the same text as a map. People pass passwords and tokens
as arguments, so both copy secrets into scan results. On most systems every
local user can read them too, which is worth a warning.

ADR-202612250558 masks the commands in the shell history. A process differs in
three ways:

- Its arguments are known separately on Linux, and have no shell quotes.
- Servers have many options that are named like a secret and hold a setting:
  `--use-service-account-credentials=true`, `--tls-private-key-file=/etc/x.key`.
  Policies check them.
- About ten resources (kubelet, containerd, CRI-O, Docker, Tomcat, JBoss, Exim)
  read their settings from the command line. The kubelet lookup compares it with
  the live one, and rejects the process when they differ.

## Decision

1. **Mask `command` and `flags`, always**, with the marker `<redacted>`. There is
   no option to get the original.
2. **Add `possibleSecret`**, true when something was masked, so that a query can
   find these processes without knowing the secret.
3. **Keep the original inside the provider.** Resources that read their settings
   from a process use `rawCommand`, which must not end up in a field, an error or
   a log message.
4. **Use the separate arguments where they are known**, so a password with spaces
   is masked as a whole. With `ps`, only its first word is.
5. **Keep settings readable.** A switch (`true`, `no`), the path of a file and the
   name of a digest are not secrets, whatever the option is called. This applies
   to the shell history as well.
6. **Do not guess that a single word is a password**, unlike in the shell history:
   a process name was not entered at a prompt.
7. **Cut nothing.** Java command lines are often longer than the limit for the
   history. Long text is worked on in parts instead.

## Security implications

- Fewer secrets reach scan results. Results of earlier scans keep them.
- Masking is incomplete by nature: `./app hunter2` is not recognized. The
  documentation of `command` says so, and `possibleSecret == false` is no proof.
- The other direction matters too: a path given as the value of a password
  option is shown. A password that has the form of a path is not masked.
- Any user can start a process with a long command line. The work grows linearly
  with its length, which a test covers.
- The error for a line of `ps` that cannot be parsed no longer has the command.
- `command("ps ax").stdout` and `/proc/<pid>/cmdline` read with `file` return the
  original, as before.

## Performance implications

About 0.13 ms for a command line of 230 characters (measured, one core), once per
process and scan. No additional reads.

## Consequences

### Positive

- Passwords in arguments can be found, without copying them.

### Negative

- **Output changes.** A query that compares `command` or `flags` with a secret, or
  expects the value of an option that is now masked, gives another result.
- The rules need care as tools change.

### Follow-up

- Environment variables of processes.
- Command lines of containers, systemd units and cron jobs.

## Alternatives considered

### Option A - Keep `command`, add a masked field

No query changes. But the field that every existing query uses, and that query
packs collect from every host, would still copy the secrets.

### Option B - Mask when a query result leaves the client

The client does not know which text is a command line, or where its arguments
end.

### Option C - Mask before the resources of the provider read the command

One place for all, but the kubelet would no longer be recognized when it has a
masked argument.

## References

- `redactProcessCommand` in `providers/os/resources/redact.go`
- `rawCommand` in `providers/os/resources/processes.go`
- ADR-202612250558: shell history with masked secrets
