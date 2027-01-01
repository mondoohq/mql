# Vercel Provider

Query configuration and security posture of your Vercel teams and projects.

## Authentication

The provider authenticates with a Vercel API token. Create one at
<https://vercel.com/account/settings/tokens>. Grant the token access to the teams you want
to scan.

Provide the token in one of two ways:

```bash
# flag
mql shell vercel --token <access_token>

# environment variable (VERCEL_TOKEN, read by the Vercel CLI, or VERCEL_API_TOKEN, read by the Terraform provider)
export VERCEL_TOKEN=<access_token>
mql shell vercel
```

### Vercel CLI

If you use the [Vercel CLI](https://vercel.com/docs/cli), the provider reuses its login. Once `vercel login` has run, no token flag or variable is needed:

```bash
vercel login
mql shell vercel
```

The provider reads `auth.json` from the Vercel CLI's global config directory, the first of these that exists: `$XDG_DATA_HOME/com.vercel.cli` when `XDG_DATA_HOME` is set, else `~/Library/Application Support/com.vercel.cli` on macOS, `~/.local/share/com.vercel.cli` on Linux, `%AppData%\com.vercel.cli\Data` on Windows; then the legacy `~/.now`. It never writes to it.

A login from `vercel login` expires after a while, and the Vercel CLI renews it on its next command. When the saved login has expired, the provider stops with an error: run `vercel whoami` to renew it. A login the Vercel CLI keeps in the OS keyring (`credStorage` set to `keyring` or `auto`) cannot be read; pass `--token` or set `VERCEL_TOKEN` instead.

### Token precedence

The first source that has a token is used:

1. `--token`
2. `VERCEL_TOKEN`
3. `VERCEL_API_TOKEN`
4. The Vercel CLI login

## Discovery

Connecting to `vercel` discovers two kinds of assets:

- **`vercel-team`** — every team the token can access (one asset per team).
- **`vercel-project`** — every project within those teams.

Scope discovery with `--discover`:

```bash
cnspec scan vercel --token <access_token> --discover teams
cnspec scan vercel --token <access_token> --discover projects
```

Restrict to a single team with `--team` (slug or ID):

```bash
cnspec scan vercel --token <access_token> --team acme
```

## Examples

```coffee
# Teams that do not enforce SAML single sign-on
vercel.teams.where(samlEnforced == false) { slug name }

# Projects whose preview deployments are publicly reachable
vercel.projects.where(ssoProtectionDeploymentType == null && passwordProtectionDeploymentType == null) { name }

# Plaintext environment variables that look like secrets
vercel.projects {
  environmentVariables.where(type == "plain" && key.contains("KEY")) { key target }
}

# Who last deployed the code behind each project's active cron jobs
vercel.projects.where(cronJobs.length > 0 && cronJobsDisabledAt == null) {
  name cronJobs
  cronJobsDeployment { createdAt creatorType creatorUsername createdBy { email role } }
}

# Non-expiring API tokens
vercel.accessTokens.where(expiresAt == null) { name origin }

# Webhooks and log drains delivering over cleartext endpoints
vercel.teams {
  webhooks.where(url.contains("http://")) { url }
  logDrains.where(url.contains("http://")) { name url }
}
```

## Notes

- Some resources (access groups, the configurable Web Application Firewall) are
  Enterprise-plan features. On Hobby and Pro plans they return empty or null
  rather than failing the scan.
- Environment variable values are never fetched; only key, type, and target are
  exposed.
- Personal-account projects (projects not owned by a team) are not currently
  discovered. Use a team-owned project or the `--team` flag.
