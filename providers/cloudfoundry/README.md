# Cloud Foundry Provider

The `cloudfoundry` provider reads a Cloud Foundry foundation through its Cloud
Controller API (v3): organizations, spaces, apps and their processes and
droplets, routes, domains, service instances and bindings, buildpacks, stacks,
roles, application security groups and feature flags. Use it to find apps on
outdated buildpacks or stacks, apps with SSH access, routes that lead nowhere,
and who holds which role.

The provider only sends GET requests to the Cloud Controller. With a UAA
client it also sends the POST request that fetches a token.

## Prerequisites

- The address of the foundation's API, for example
  `https://api.sys.example.com` (`cf api` prints it). Only https is accepted.
- A login: a UAA client, or an access token.

## Authentication

Arguments:

- `API_URL`: address of the foundation's API. `api.sys.example.com` and
  `https://api.sys.example.com/v3` mean the same.

Flags:

- `--client-id`, `--client-secret`: a UAA client with the
  `client_credentials` grant. The provider fetches tokens from the login
  server the API names and renews them. Defaults to `CLOUDFOUNDRY_CLIENT_ID`
  and `CLOUDFOUNDRY_CLIENT_SECRET`.
- `--token`: an access token, as `cf oauth-token` prints it. It is used as it
  is and not renewed, so it suits a short scan. Defaults to
  `CLOUDFOUNDRY_TOKEN`.
- `--insecure`, `-k`: skip the verification of the server's certificate.

A flag wins over the environment, and a token over a client.

```shell
export CLOUDFOUNDRY_CLIENT_ID=<client_id>
export CLOUDFOUNDRY_CLIENT_SECRET=<client_secret>
mql shell cloudfoundry https://api.sys.example.com
```

```shell
CLOUDFOUNDRY_TOKEN="$(cf oauth-token)" mql shell cloudfoundry https://api.sys.example.com
```

> Prefer the environment variables to the flags: a secret on the command line
> is visible in the process list and the shell history.

### What the login sees

**The roles of the login decide what a scan sees.** Cloud Foundry leaves out
the orgs and spaces a login has no role in, without an error. A scan with a
login that is auditor of one space reports one space, and nothing says that
there are more.

For a scan of the whole foundation, give the UAA client the authority
`cloud_controller.global_auditor`. It reads everything except what holds
secrets. For one part of the foundation, give the client the authority
`cloud_controller.read` and assign it the roles `OrgAuditor` and
`SpaceAuditor` there (`cf set-space-role CLIENT_ID ORG SPACE SpaceAuditor --client`).
Without one of the two authorities, the Cloud Controller answers the
client's token with 401.

A field the login may not read is an error of the kind `forbidden`, not an
empty value. The environment variables of an app, of which the provider only
reads the names, are refused to auditors and to the global auditor: they need
the role `SpaceDeveloper` or the authority `cloud_controller.admin_read_only`.

## Examples

Apps and where they run:

```shell
mql run cloudfoundry https://api.sys.example.com -c "cloudfoundry.apps { name state lifecycleType space { name organization { name } } }"
```

Buildpacks and stacks that apps were built with:

```shell
mql run cloudfoundry https://api.sys.example.com -c "cloudfoundry.apps { name droplet { stack { name } buildpacks image } }"
```

Started apps that can be reached over SSH:

```shell
mql run cloudfoundry https://api.sys.example.com -c "cloudfoundry.apps.where(state == 'STARTED' && sshEnabled == true) { name }"
```

Routes that lead to no app:

```shell
mql run cloudfoundry https://api.sys.example.com -c "cloudfoundry.routes.where(apps.length == 0) { url space { name } }"
```

Who can deploy to a space:

```shell
mql run cloudfoundry https://api.sys.example.com -c "cloudfoundry.roles.where(type == 'space_developer') { user { id name } space { name } }"
```

Apps bound to user-provided services:

```shell
mql run cloudfoundry https://api.sys.example.com -c "cloudfoundry.serviceInstances.where(type == 'user-provided') { name bindings { app { name } } }"
```

## Notes

- `cloudfoundry.app.environmentVariableNames` holds only the names. The
  values often hold credentials and are not read into results. The command of
  a process and the credentials of a service binding are not read either.
- A part of the API a foundation does not have is an error of the kind
  `not applicable`. Korifi, for example, has no feature flags.
- Korifi gives buildpacks and stacks no GUID and lists no users. `id` is then
  null, and the user of a role is known by its GUID alone.
- A UAA client that holds a role is listed as a user without a `name`. Its
  `presentationName` is the client ID.
- Each list is read once per scan, in pages of 500. References between
  resources resolve through these lists. `droplet`, `sshEnabled` and
  `environmentVariableNames` cost one request per app.

### What was tested

The provider was tested against two foundations:

- Cloud Foundry with the Cloud Controller API 3.240.0 and UAA
  ([kind-deployment](https://github.com/cloudfoundry/kind-deployment),
  cf-deployment v64.0.0), with UAA clients and with an access token.
- Korifi 0.18.0, with an access token.

Not tested against a foundation, and built from the documentation of the
Cloud Controller instead: managed service instances, service keys and tcp
routes.

## Local test foundation

[Korifi](https://github.com/cloudfoundry/korifi) offers the Cloud Foundry API
on Kubernetes and runs on a local kind cluster. Follow its `INSTALL.kind.md`,
then create a token for a service account with a role in the foundation:

```shell
kubectl -n cf create serviceaccount scanner
cf set-space-role system:serviceaccount:cf:scanner <org> <space> SpaceAuditor
CLOUDFOUNDRY_TOKEN="$(kubectl -n cf create token scanner)" mql shell cloudfoundry https://localhost --insecure
```
