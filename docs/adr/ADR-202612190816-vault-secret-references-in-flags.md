# ADR-202612190816: Vault secret references in CLI flags

- **Status:** Proposed
- **Date:** 2026-12-19
- **Deciders:** TBD
- **Consulted / Informed:** owners of the CLI and of the vault backends

## Context

Connectors take credentials as flags: `--token`, `--password`,
`--client-secret`, `--private-key` and so on. Each provider's `ParseCLI` turns
the flag values into the asset's connection, with the secret inline. That is
fine for a person at a terminal. It is not fine for a program that runs mql or
cnspec on someone's behalf (an IDE extension, a CI wrapper, a scheduler),
because:

- **The secret is on the command line.** Every process on the machine can read
  it from the process list while the scan runs.
- **The program has to keep the secret somewhere** to run the scan again
  later, and it ends up writing its own credential store.

mql already has a vault abstraction (`providers-sdk/v1/vault`) with backends
for the OS keychain (`keyring`: macOS Keychain, Windows Credential Manager, the
Linux Secret Service), encrypted files, HashiCorp Vault and the cloud secret
managers. But a vault is only reachable from an inventory file: `spec.vault`
names it, and connection credentials point into it by `secret_id`. A
flag-driven scan has no way to use one.

Two smaller gaps sit next to this:

- `vault add-secret SECRETID SECRETVALUE` takes the secret as an argument, so
  storing a secret puts it in the process list too.
- There is no way to name a vault without also writing an inventory of assets.

## Decision

### 1. `vault://` references in flag values

Any string flag value of the form `vault://<secret-id>` is replaced by the
value of that secret before the flags are handed to the provider's
`ParseCLI`. The replacement happens once, in the CLI
(`cli/providers/providers.go`), so it works for every provider and every
connector without provider changes.

```sh
cnspec scan github org acme --token vault://github-acme --vault-config ~/.config/mondoo/vault.yml
```

- Only whole values are replaced. `vault://` inside a longer string is left
  alone.
- String-array flag values are resolved element by element.
- A reference that can't be resolved (no vault configured, secret missing,
  vault error) stops the command with an error that names the flag and the
  secret ID, never the value.
- Resolved values are never logged.

### 2. `--vault-config <file>`

A new flag on every connector command (and `MONDOO_VAULT_CONFIG` when the flag
is not set) points at an inventory file whose `spec.vault` names the vault.
This is the same file `vault configure --inventory-file` already writes, so an
existing inventory works, and a file with only `spec.vault` is enough. Without
either, a `vault://` reference is an error.

The flag is one of the CLI's built-in connector flags, next to `--record`, so
every command that takes a connector has it (in mql and in programs built on
this CLI package, such as cnspec) and it is never passed to a provider.

### 3. `vault add-secret SECRETID -`

When the value argument is `-` or missing, `add-secret` reads it from stdin
(without the trailing newline). The two-argument form keeps working.

### 4. `login --token -` and `vault delete-secret`

The same two problems apply around the vault:
- `login --token <t>` puts a registration token in the process list. With
  `--token -`, `login` reads the token from stdin.
- Programs that store secrets also need to remove them. `vault delete-secret
  SECRETID --inventory-file <file>` removes one. The keyring and
  encrypted-file vaults now implement delete (they returned "not
  implemented"); deleting a missing secret reports it as not found. The cloud
  secret managers and HashiCorp Vault still do not implement delete.

## Security implications

- A secret passed by reference is not in the process list and not in the
  shell history. It is still in the memory of the CLI and of the provider
  process, as it is today.
- Storing a secret from stdin and a registration token from stdin close the
  same exposure for `vault add-secret` and `login`.
- Anyone who can run the CLI as the user and read the vault configuration can
  resolve a reference. That is the access the vault backend already grants;
  references add no new way in.
- Errors and logs name the flag and the secret ID. Secret IDs should not be
  secrets themselves.
- Stdin input is limited to 1 MiB.

## Performance implications

- No cost when no flag value is a reference: the vault is opened only when one
  is found.
- With references, one vault read per reference before the scan starts. For
  the OS keychain that is a local call.

## Consequences

- Programs can keep credentials in the user's OS keychain through mql's
  existing vault backends and pass only references on the command line.
- Re-running a scan needs only the references, not the secrets.
- A flag value that happens to start with `vault://` is now interpreted. No
  known connector takes such values; a value that really needs the literal
  prefix can't be passed by flag (use an inventory file).
- Inventory files are unchanged: they keep using `secret_id` on credentials.

## Alternatives considered

- **Export the inventory a flag invocation produces**, with secrets swapped
  for vault references, and scan from that file. Generic too, but two runs per
  scan and a larger change.
- **Environment variables per provider.** Only some providers read them, each
  with its own names, and environment variables are visible to the process's
  children.
- **Callers build inventory files themselves.** That duplicates every
  provider's flag-to-connection logic outside the provider.
