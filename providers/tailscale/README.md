# Tailscale Provider

Use the tailscale provider to query devices, users, DNS namespaces, and more information about a Tailscale network,
known as a `tailnet`.

## Authentication

To authenticate using an API access token:

```
mql shell tailscale --token <access-token>
```

To authenticate using an OAuth client:

```
mql shell tailscale --client-id <id> --client-secret <secret>
```

You can also use the default environment variables `TAILSCALE_OAUTH_CLIENT_ID`, `TAILSCALE_OAUTH_CLIENT_SECRET`,
and `TAILSCALE_TAILNET` to provide your credentials.

If you are using an API access token instead of an OAuth client, use the `TAILSCALE_API_KEY` variable instead.

### Workload identity federation

A workload that already holds an OIDC identity token (GitHub Actions, a cloud identity, a Kubernetes service account)
can trade it for a short-lived Tailscale API token, so no long-lived key is stored. Tailscale's documentation:
[Workload identity federation](https://tailscale.com/docs/features/workload-identity-federation).

Set it up in Tailscale:

1. In the admin console, open **Trust credentials**, add a credential and select **OpenID Connect**.
2. Pick the issuer (for example GitHub Actions) or enter a custom issuer URL. The issuer must be publicly reachable.
3. Set the subject your workload presents (wildcards are allowed) and, optionally, custom claims.
4. Grant read scopes for what you plan to query (at minimum `devices:core:read`).
5. Copy the **Client ID** and the **Audience**. Neither is a secret.

Then pass the client ID and a file holding the identity token:

```
mql shell tailscale --client-id <client-id> --identity-token-file <path>
```

The client ID can also come from `TAILSCALE_OAUTH_CLIENT_ID`. The identity token must carry the audience Tailscale
generated (`api.tailscale.com/<client-id>`). mql exchanges it at `https://api.tailscale.com/api/v2/oauth/token-exchange`,
exchanges again before the API token expires, and once more if the API answers 401. The file is read again whenever a
new exchange needs a fresh identity token, so a rotated file is picked up. `--identity-token-file` cannot be combined
with `--token`, `--client-secret`, `TAILSCALE_API_KEY` or `TAILSCALE_OAUTH_CLIENT_SECRET`.

GitHub Actions example:

```yaml
permissions:
  id-token: write
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Fetch the OIDC identity token
        env:
          TS_CLIENT_ID: ${{ vars.TS_CLIENT_ID }}
        run: |
          curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=api.tailscale.com/$TS_CLIENT_ID" \
            | jq -r .value > "$RUNNER_TEMP/tailscale-id-token"
      - name: Scan the tailnet
        run: |
          cnspec scan tailscale --client-id "${{ vars.TS_CLIENT_ID }}" \
            --identity-token-file "$RUNNER_TEMP/tailscale-id-token"
```

GitHub's identity tokens are valid for a few minutes. For a scan that runs longer, fetch the token again into the same
file before it expires.

## Examples

**List all devices in a tailnet**

```shell
mql> tailscale.devices()
```

**Get information on a single device**

```shell
mql> tailscale.device(id: "55161288425123456") {*}
tailscale.device: {
  id: "55161288425123456"
  isExternal: false
  os: "linux"
  created: 2021-06-25 12:34:34 -0700 PDT
  updateAvailable: true
  nodeKey: "nodekey:abc123"
  lastSeen: 2024-03-25 08:01:04 -0700 PDT
  user: "afiune@mondoo.com"
  hostname: "raspberrypi"
  clientVersion: "1.10.0-t766ae6c10-g3e6822772"
  authorized: true
  blocksIncomingConnections: false
  addresses: [
    0: "100.71.181.41"
    1: "abc1:abc1:a1e0:ab12:abc1:cd96:abc1:bf33"
  ]
  keyExpiryDisabled: true
  expires: 2022-08-02 18:55:39 -0700 PDT
  name: "raspberrypi.tail1a4a6.ts.net"
  machineKey: "mkey:abc123"
  tailnetLockKey: ""
  tailnetLockError: ""
}
```

**List all users in a tailnet**

```shell
mql> tailscale.users()
```

**Get information on a single user**

```shell
mql> tailscale.user(id: "uiR4AD141DAA") {*}
tailscale.user: {
  id: "uiR4AD141DAA"
  type: "member"
  deviceCount: 64
  createdAt: 2021-06-24 11:17:02.151878675 -0700 PDT
  loginName: "afiune@mondoo.com"
  status: "active"
  lastSeenAt: 2025-02-18 13:56:23.715800061 -0800 PST
  tailnetId: "12345678900012344"
  profilePicUrl: "https://lh3.googleusercontent.com/a/ACg8ocKPxpFdO4al-Si9YXhJz_iN9qnZ-8h5UorbQrKWxrS-uPutP6E=s96-c"
  role: "owner"
  displayName: "Salim Afiune Maya"
}
```

## Advanced Usage

**Discover all devices (any computer or mobile device) that join the tailnet `example.com`**

```shell
mql shell tailscale example.com --discover devices
```
