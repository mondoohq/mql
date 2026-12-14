# Oracle Cloud Infrastructure Provider

Query an Oracle Cloud Infrastructure tenancy: identity, compute, networking, storage, databases, and the security services.

```bash
cnspec shell oci
cnspec scan oci --filters regions=us-ashburn-1
```

## Authentication

`--auth-method` picks how the provider signs requests. The default, `api-key`, uses an API signing key. The other methods need no key on disk:

| `--auth-method` | Use it on |
|---|---|
| `instance-principal` | a compute instance in a dynamic group |
| `resource-principal` | OCI Functions |
| `workload-identity` | an OKE pod |
| `security-token` | a profile created by `oci session authenticate` (`--profile` or `OCI_CLI_PROFILE` selects it) |

### API key

An API key configuration has six values: tenancy, user, fingerprint, region, private key, and the key's passphrase if it is encrypted. Each one is resolved on its own, in the OCI CLI's order:

1. the command-line flag, or the inventory connection;
2. the OCI CLI environment variable;
3. the config file profile.

A flag sets only its own value, so `--region` alone keeps everything else from the environment or the config file.

| Value | Flag | Environment variable | Config file key |
|---|---|---|---|
| Tenancy OCID | `--tenancy` | `OCI_CLI_TENANCY` | `tenancy` |
| User OCID | `--user` | `OCI_CLI_USER` | `user` |
| Key fingerprint | `--fingerprint` | `OCI_CLI_FINGERPRINT` | `fingerprint` |
| Region | `--region` | `OCI_CLI_REGION` | `region` |
| Private key file | `--key-path` | `OCI_CLI_KEY_FILE` | `key_file` |
| Private key content | (none, see below) | `OCI_CLI_KEY_CONTENT` | |
| Key passphrase | `--key-secret` | `OCI_CLI_PASSPHRASE` | `pass_phrase` |
| Config file | `--config-file` | `OCI_CLI_CONFIG_FILE` | |
| Profile | `--profile` | `OCI_CLI_PROFILE` | |

The config file defaults to `~/.oci/config` and the profile to `DEFAULT`. With neither chosen, the provider also reads `~/.oraclebmc/config` and the `TF_VAR_*` variables, as the OCI Go SDK does. A config file that does not exist is not an error when the flags and environment supply every value.

When one source names both, inline key content wins over a key file.

```bash
# Config file only
cnspec shell oci
cnspec shell oci --config-file /path/to/config --profile MYPROFILE

# Environment only, for CI
export OCI_CLI_TENANCY=ocid1.tenancy.oc1..<id>
export OCI_CLI_USER=ocid1.user.oc1..<id>
export OCI_CLI_FINGERPRINT=<fingerprint>
export OCI_CLI_REGION=us-ashburn-1
export OCI_CLI_KEY_CONTENT="$(cat /path/to/key.pem)"   # or OCI_CLI_KEY_FILE=/path/to/key.pem
cnspec scan oci

# A flag overrides one value of the profile
cnspec shell oci --profile MYPROFILE --region eu-frankfurt-1

# Everything on the command line
cnspec shell oci --tenancy <tenancy_ocid> --user <user_ocid> --region <region> \
  --key-path <path_to_private_key> --fingerprint <key_fingerprint>
```

### Private key content

There is no flag for the private key itself. A value on the command line ends up in shell history and in the process list, where any local user can read it. Pass the key content in `OCI_CLI_KEY_CONTENT`, or point at a file with `--key-path` or `OCI_CLI_KEY_FILE`. In an inventory, a `private_key` credential carries the key from a file or from a vault:

```yaml
spec:
  assets:
    - connections:
        - type: oci
          options:
            tenancy: ocid1.tenancy.oc1..<id>
            user: ocid1.user.oc1..<id>
            fingerprint: <fingerprint>
            region: us-ashburn-1
          credentials:
            - type: private_key
              private_key_path: /path/to/key.pem
```

## Permissions

The user or principal needs read access to what you want to query. The `inspect` and `read` verbs across the tenancy cover the provider, for example `Allow group Auditors to read all-resources in tenancy`.

## Discovery

`cnspec scan oci` discovers with `auto` unless `--discover` names targets.

| Target | Scans |
|---|---|
| `auto`, `all` | The tenancy and every resource target |
| `resources` | Every resource target, without the tenancy |
| `tenancy` | The tenancy |
| `identity-users`, `objectstorage-buckets`, ... | That resource type |

As with the AWS provider's account, the tenancy is an asset only when a target asks for it. To scan one compartment's resources without the tenancy:

```bash
cnspec scan oci --discover resources --filters compartments=prod
```
