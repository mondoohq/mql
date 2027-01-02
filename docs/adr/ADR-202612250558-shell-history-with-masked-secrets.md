# ADR-202612250558: Shell history with masked secrets

- **Status:** Proposed
- **Date:** 2026-12-25
- **Deciders:** TBD
- **Consulted / Informed:** owners of the os provider

## Context

Shells save what a user enters in a file in the home directory. After an
incident it shows what was run. It also holds the passwords and tokens that
were part of a command, in clear text and for years, and people do not know.

A query for this has two needs that conflict: show the command, and do not copy
its secrets into scan results, which more people can read than the file.

The formats differ more than their documentation says. The same commands
entered in five shells on debian:12 (2026-12-25) gave:

| shell | file | times | command with several lines | other |
|---|---|---|---|---|
| bash 5.2 | text | with `HISTTIMEFORMAT` | several lines, only a time tells where one ends | |
| zsh 5.9 | text | with `EXTENDED_HISTORY` | backslash before the newline | bytes from 0x83 are encoded, so UTF-8 text is not readable as is |
| fish 3.6 | text, looks like YAML | always | `\n` | backslashes doubled |
| ksh93 | binary | no | as is | NUL between commands |
| ash (alpine:3.20) | text | no | | |

## Decision

Add `user.shellHistory`, a list of `shellCommand`, with `files` and `truncated`.

1. **Mask in the provider, always.** The text passes through one function before
   it is put in a field. There is no option to get the original, and an unmasked
   command is in no error, ID or log message.
2. **Warn with `possibleSecret`.** It is true when something was masked. The
   secret is still in the file, so the user has to change it and remove the
   command. A reference such as `--password "$DB_PASSWORD"` is no secret; it is
   kept and does not set the flag.
3. **Recognize secrets by where they are.** The command line is split into words
   like a shell does it, then these are masked: values of variables, flags,
   headers and JSON fields named like a secret; the password flags of common
   tools (`mysql -p`, `curl -u`, `sshpass -p`); URLs; tokens with a known shape;
   text piped into a command that reads a password; and a single word that looks
   like a password, entered at the wrong prompt. Quoted command lines
   (`ssh host '...'`) and substitutions are followed. This extends the
   existing masking of AI tool settings, with the same `<redacted>` marker.
4. **When in doubt, mask.** A masked word that was no secret costs some detail. A
   secret that was not masked is spread. This includes a single word of eight or
   more characters that mixes letters and digits with upper case or
   punctuation: `Python3.11` is masked, `python3.11` and `./Install2026.sh` are
   not.
5. **Default file locations only.** `HISTFILE` can point elsewhere; finding it
   would mean evaluating the startup files of the shell.
6. **Only regular files are read.** Linking the history to `/dev/null` is a
   common way to turn it off, and a pipe would block the scan.
7. **An unreadable file is `Forbidden` for that user**, and does not affect
   other users. No history file is an empty list.
8. **Bounds:** the last 32 MiB of a file, the newest 10000 commands per user, and
   16 KiB per command. `truncated` says when commands were left out.

Windows is `NotApplicable` for now.

## Security implications

- **Masking is incomplete by nature.** A secret that looks like any other
  argument (`./deploy.sh hunter2`) is not recognized. The documentation of
  `command` says so, and results with commands have to be treated as sensitive.
- `possibleSecret == false` is therefore not proof that there is no secret.
- `file.content` returned these files unmasked before, and still does.
- Commands show what a person did. They are read only when a query asks.
- Any user controls their own history file. The work per command is linear and
  bounded, and a link to a file of another user is read as the account of the
  scan: its lines would be listed as commands. Password hashes, as in
  `/etc/shadow`, are masked.

## Performance implications

Files are read once per user, on first use. The limits above bound the work.
Lines built to be expensive (1 MiB of unclosed quotes or substitutions) are
covered by a test.

## Consequences

### Positive

- Users learn which of their secrets are exposed, without exposing them further.
- The masking can be used for other command lines, such as those of processes.

### Negative

- The list of tools needs care as tools change.
- Some harmless words are masked.

### Follow-up

- PowerShell history.
- Masking of process command lines and environment variables.

## Alternatives considered

### Option A - Return commands as they are, with a warning

Turns a read of history into a copy of every password in it.

### Option B - Return only whether there is a secret

Safe, but the user cannot tell which command, and so which secret, is meant.

### Option C - Mask by the entropy of words

Finds random tokens and misses the passwords people choose. Commit hashes and
file names would be masked.

## References

- `providers/os/resources/shellhistory/`, `providers/os/resources/shell_history.go`
- `redactCommandLine` in `providers/os/resources/redact.go`
- ADR 046: errors as kinds
