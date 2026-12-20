# env0 Provider

The `env0` provider queries the configuration and security posture of an env0 organization: organization settings and policies, users and custom roles, teams and their role assignments, projects and their deployment policies and budgets, templates, environments, configuration variables, deployment credentials, API keys, agents, approval policies, custom flows, notifications, SSH keys, and VCS connections.

It reads metadata only. It never reads a secret value: configuration variable values (sensitive or not), credential secrets, API key secrets, SSH key material, and notification destinations (Slack and Teams webhook URLs) are left out of the API records before they are decoded.

## Authentication

The provider authenticates with an env0 API key (basic auth: the key ID and its secret).

Arguments:

- `--api-key` - the API key ID. Defaults to `ENV0_API_KEY`.
- `--api-secret` - the API key secret. Defaults to `ENV0_API_SECRET`.
- `--organization-id` - the organization to scan. Needed only when the key can access several organizations (a personal API key of a user in several organizations). Defaults to `ENV0_ORGANIZATION_ID`.
- `--api-endpoint` - the API endpoint. Defaults to `ENV0_API_ENDPOINT`, then `https://api.env0.com`.

```shell
export ENV0_API_KEY=<key id>
export ENV0_API_SECRET=<key secret>
mql shell env0
```

```shell
mql shell env0 --api-key <key id> --api-secret <key secret> --organization-id <organization id>
```

> Create an organization API key in **Organization Settings > API Keys**. Use a key with the **Admin** organization role for a complete scan. A key with the **User** role sees only the projects it has a role on; a list env0 refuses to it reports a `forbidden` error rather than an empty list.

## Usage

```shell
mql shell env0
cnspec scan env0
```

## Examples

**Organization guardrails**

```shell
mql> env0.organization { name maxTtl maxTtlHours defaultTtl oidcEnabled ssoEnabled requireDestroyEnvironmentPermission apiKeyMaxLifetimeSeconds }
```

**Projects that do not require approval before apply**

```shell
mql> env0.organization.projects.where(policy.requiresApprovalDefault == false) { name hierarchy }
```

**Environments without drift detection**

```shell
mql> env0.organization.environments.where(driftDetectionEnabled == false) { name status project.name }
```

**Variables whose name suggests a secret but that are not marked sensitive**

```shell
mql> env0.organization.projects { configurationVariables.where(name == /(?i)(password|secret|token|key)/ && sensitive == false) { name scope } }
```

**Admin API keys and when they were last used**

```shell
mql> env0.organization.apiKeys.where(organizationRole == "Admin") { name createdAt lastUsedAt expiresAt }
```

**Environments that never expire**

```shell
mql> env0.organization.environments.where(ttlExpiresAt == null && archived == false) { name project.name createdBy.email }
```

**Everything one user can reach**

```shell
mql> env0.organization.users.where(email == "alice@example.com") { teams { name } roleAssignments { project.name role accessSource } }
```

**Who has access to a project, and through what**

```shell
mql> env0.organization.projects.where(name == "Production") { userRoleAssignments { user.email role accessSource team.name } teamRoleAssignments { team.name role } }
```

## Resources

`env0.organization` is the entry point. Every other resource is reached from it: `users`, `customRoles`, `teams`, `teamRoleAssignments`, `projects` (with `policy`, `budget`, `subProjects`, `teamRoleAssignments`, `userRoleAssignments`, `credentials`, `agent`, `approvalPolicies`, `customFlows`, `notificationAssignments`), `templates`, `environments`, `configurationVariables`, `credentials`, `apiKeys`, `agents`, `approvalPolicies`, `customFlows`, `notifications`, `sshKeys`, and `vcsConnections`. The resource reference is generated from the `.lr` schema.

## Verification

```shell
mql run env0 -c "env0.organization { id name apiKeyRole }"
```

`apiKeyRole` is the organization role of the API key. `User` means some lists may report `forbidden`.
