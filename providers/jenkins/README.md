# Jenkins Provider

The `jenkins` provider connects to a Jenkins controller and inventories its
security configuration, installed plugins, jobs, build agents, and stored
credential metadata through read-only queries. It's built to audit the
controller's access-control posture (authentication, CSRF protection, agent
ports), plugin currency, and the credential and job surface a pipeline can
reach.

Credential secret material (passwords, private keys, tokens) is never
fetched or exposed. Only identifying metadata is read.

## Prerequisites

A Jenkins user with **Overall/Read** permission on the controller, plus a
per-user API token. `jenkins.plugins` additionally needs **Overall/Administer**
or **Overall/SystemRead**, and `jenkins.credentials` needs
**Credentials/View**, also on every folder that does not inherit the global
permissions. Without them, those fields fail with an error that names the
missing permission; they never come back as an empty or shortened list.

The security realm, authorization strategy, `permissionGrants`, markup
formatter and API token settings of `jenkins.security` are read from the
configuration export of the
[Configuration as Code](https://plugins.jenkins.io/configuration-as-code/)
plugin. They need that plugin on the controller and a user with
**Overall/Administer** or **Overall/SystemRead**; without the plugin they fail
as not applicable. `anonymousReadAllowed` sends one request without
credentials to the controller.

## Authentication

Authentication uses a Jenkins username paired with a per-user API token
over HTTP Basic auth.

Arguments:

- `--url` - the Jenkins base URL.
- `--user` - the user to authenticate as.
- `--token` - that user's Jenkins API token.
- `--insecure` (`-k`) - skip TLS certificate verification, for a controller
  behind a certificate the scanning machine cannot verify.

```shell
mql shell jenkins --url https://jenkins.example.com --user USER --token TOKEN
```

> Create an API token from Jenkins under **Your user page > Configure >
> API Token > Add new Token**. Use a token rather than the account
> password; Jenkins rejects passwords for API requests when security
> realms such as SSO are in use.

You can also use the jenkins-cli environment variables `JENKINS_URL`,
`JENKINS_USER_ID` and `JENKINS_API_TOKEN` to provide your connection details.
`JENKINS_USER` and `JENKINS_TOKEN` are still read when the jenkins-cli names
are unset, but they are deprecated and will be removed in Mondoo 16.

Requests go through the proxy that the environment (`HTTPS_PROXY`,
`HTTP_PROXY`, `NO_PROXY`) or the operating system configures, and each one
times out after 30 seconds.

## Usage

Open an interactive shell:

```shell
mql shell jenkins
```

## Discovery

The provider models a single asset per controller; there are no
`--discover` child-asset targets in this initial release.

The asset is identified by the controller's address: host, port (when it is
not the default) and context path. The scheme is not part of it, so a
controller scanned over `http` and over `https` is one asset.
`asset.version` is the Jenkins core version.

## Examples

**Controller version and operating mode**

```shell
mql> jenkins { url version mode quietingDown }
```

**Controllers running with access control turned off**

With security disabled, anyone who can reach the controller has
administrative rights on it.

```shell
mql> jenkins.security { securityEnabled csrfProtectionEnabled agentPort }
```

**Plugins with an available update**

An outdated plugin is the most common route to a controller compromise, so
this is the list that matters most for patching.

```shell
mql> jenkins.plugins.where( hasUpdate == true ) { shortName version }
```

**Jobs that are buildable but undocumented**

```shell
mql> jenkins.jobs.where( buildable == true && description == "" ) { fullName class }
```

**Stored credentials outside the global domain**

Folder-scoped and non-default-domain credentials are easy to lose track
of, since they don't appear in the controller's main credentials view.

```shell
mql> jenkins.credentials.where( store != "system" || domain != "_" ) { id typeName store domain }
```

**Credentials kept in a folder, with the folder that holds them**

`folder` is the folder, multibranch project or organization folder whose
store keeps the credential. It is null for the system store.

```shell
mql> jenkins.credentials.where( folder != null ) { id typeName folder { fullName class } }
```

**Agents that are offline for an unexplained reason**

```shell
mql> jenkins.nodes.where( offline == true && temporarilyOffline == false ) { name offlineCauseReason }
```

## Resources

See `resources/jenkins.lr` for the full schema. Top-level resources:
`jenkins`, `jenkins.security`, `jenkins.plugin`, `jenkins.job`,
`jenkins.node`, and `jenkins.credential`.

## Verification

`jenkins { version }` confirms the connection authenticates and the
controller answers. `jenkins.plugins` and `jenkins.credentials` confirm the
account has the extra permissions above; each reports the missing
permission if not. An empty `jenkins.credentials` without an error means the
controller holds no credentials, or has no Credentials plugin.

`jenkins.jobs` lists the whole job tree at any nesting depth: one request
reads eleven levels of folders, and each folder at the last level is read
with a request of its own.

## Troubleshooting

- **"a Jenkins base URL is required"** - pass `--url` or set
  `JENKINS_URL`.
- **"a Jenkins username and API token are required"** - pass
  `--user`/`--token` or set `JENKINS_USER_ID`/`JENKINS_API_TOKEN`.
- **401 or 403 from every query** - the token was rejected, or the account
  lacks **Overall/Read**. Regenerate the token from the user's configure
  page and confirm the account can load the Jenkins dashboard.
- **"cannot see the credentials store of ..."** - the account has
  **Credentials/View** globally, but the named folder does not inherit it.
  Grant the permission on that folder; the list is not returned without it,
  because it would be missing that folder's credentials.
- **"certificate signed by unknown authority"** - the controller's
  certificate is not trusted by this machine. Add its CA to the system trust
  store, or pass `--insecure`.
- **"the server did not identify as Jenkins"** - the URL answers, but not
  as a Jenkins controller (no `X-Jenkins` header). Check the URL, including
  any context path such as `/jenkins`.
