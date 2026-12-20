# HCP Terraform Provider

The `tfe` provider queries the configuration and security posture of HCP
Terraform and Terraform Enterprise: organization settings (two-factor
enforcement, session lifetime, cost estimation, health assessments), members,
teams and their workspace and project access, projects, workspaces and how they
run, variables and variable sets, policy sets and policies, agent pools, VCS
connections, SSH keys, and the metadata of organization, team and user API
tokens.

It never reads a secret value: variables expose their `sensitive` flag but not
their value, and tokens, SSH keys and VCS connections expose only metadata.

## How it differs from `hcp` and `terraform`

- `tfe` talks to the HCP Terraform / Terraform Enterprise API (workspaces, runs,
  teams, policy sets).
- `hcp` talks to the HashiCorp Cloud Platform API (HCP organizations and
  projects, and the Vault, Consul, Boundary, Packer and Waypoint services).
- `terraform` reads Terraform files from disk: HCL configuration, plan JSON and
  state JSON. It makes no API calls.

## Authentication

Arguments:

- `--token` - an HCP Terraform or Terraform Enterprise API token (user, team
  or organization token). Defaults to the `TFE_TOKEN` environment variable,
  then to the Terraform CLI's `TF_TOKEN_<hostname>` variable for the instance
  (`TF_TOKEN_app_terraform_io` for HCP Terraform). As in Terraform, dots in the
  hostname are written `_` and hyphens `__`, so `tfe-1.example.com` is
  `TF_TOKEN_tfe__1_example_com`.
- `--hostname` - the instance hostname for Terraform Enterprise. Defaults to
  `TFE_HOSTNAME`, then `app.terraform.io`.
- `--organization` - scope the connection to one organization. Defaults to
  `TFE_ORGANIZATION`.

```shell
mql shell tfe --token TOKEN
mql shell tfe --token TOKEN --hostname tfe.example.com --organization acme
```

> Create a token under **User settings > Tokens**, or a team token under
> **Organization settings > Teams > API tokens**. Some fields need owner-level
> permissions: the organization token and team tokens are listed only for a
> token that may manage them.

## Discovery

Without `--organization`, the connection discovers every organization the token
can read as its own asset (`--discover organizations`, the default `auto`, or
`all`). Each organization asset has the platform `tfe-organization` and is
rooted at `tfe.organization`.

```shell
cnspec scan tfe --token TOKEN
```

## Examples

Organizations that do not require two-factor authentication:

```shell
mql> tfe.organizations.where(collaboratorAuthPolicy != "two_factor_mandatory") { name twoFactorConformant }
```

Members of the owners team and their two-factor state:

```shell
mql> tfe.organization.teams.where(name == "owners") { memberCount members { username twoFactorEnabled } }
```

Workspaces that apply without confirmation:

```shell
mql> tfe.organization.workspaces.where(autoApply == true) { name executionMode vcsRepo }
```

Non-sensitive environment variables whose name suggests a secret:

```shell
mql> tfe.organization.workspaces { variables.where(sensitive == false && key == /(?i)(secret|token|password|key)/) { key category } }
```

Teams that can apply plans in a workspace:

```shell
mql> tfe.organization.workspaces { name teamAccess.where(canApply == true) { team.name access } }
```

Policies whose failure does not stop a run:

```shell
mql> tfe.organization.policies.where(blocking == false) { name kind enforcementLevel }
```

Workspaces with no policy set enforcing on them:

```shell
mql> tfe.organization.workspaces.where(policySets.length == 0) { name }
```

Who may read each workspace's state:

```shell
mql> tfe.organization.workspaces { name globalRemoteState remoteStateConsumers { name } }
```

Workspaces each team can reach, and at which level:

```shell
mql> tfe.organization.teams { name workspaceAccess { access workspace.name } }
```

Workspaces scheduled for auto-destroy, and their tags:

```shell
mql> tfe.organization.workspaces.where(autoDestroyAt != null) { name autoDestroyAt tags }
```

Team tokens unused for 90 days:

```shell
mql> tfe.organization.teamTokens.where(lastUsedAt == null || lastUsedAt < time.now - 90*time.day) { description createdAt lastUsedAt expiresAt }
```

## Resources

`tfe`, `tfe.organization`, `tfe.organizationMembership`, `tfe.user`,
`tfe.team`, `tfe.teamAccess`, `tfe.teamProjectAccess`, `tfe.project`,
`tfe.workspace`, `tfe.variable`, `tfe.variableSet`, `tfe.run`,
`tfe.policySet`, `tfe.policy`, `tfe.agentPool`, `tfe.oauthClient`,
`tfe.sshKey`, `tfe.organizationToken`,
`tfe.teamToken` and `tfe.userToken`. Names follow the resources of the
hashicorp/tfe Terraform provider (`tfe_organization`, `tfe_workspace`,
`tfe_team_access`, ...). The field reference is generated from the `.lr`
schema.

## Verification

```shell
mql> tfe.currentUser { username isServiceAccount }
mql> tfe.organizations { name }
```

An empty `tfe.organizations` means the token is not a member of any
organization.
