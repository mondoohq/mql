// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The records are decoded by struct tag alone: a mistyped tag compiles and
// yields a zero value, which reads as a confident false or empty string. These
// tests pin each tag against payloads shaped like the documented responses.
// No live Buildkite organization was available, so every payload is synthetic.

func decode[T any](t *testing.T, payload string) T {
	t.Helper()
	var v T
	require.NoError(t, json.Unmarshal([]byte(payload), &v))
	return v
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/pipelines (list example).
const pipelinePayload = `{
  "id": "849411f9-9e6d-4739-a0d8-e247088e9b52",
  "graphql_id": "UGlwZWxpbmUtLS1lOTM4ZGQxYy03MDgwLTQ4ZDQtODkxYy0wNzI0NjAwODU0MTU=",
  "url": "https://api.buildkite.com/v2/organizations/my-great-org/pipelines/my-pipeline",
  "web_url": "https://buildkite.com/my-great-org/my-pipeline",
  "name": "My Pipeline",
  "slug": "my-pipeline",
  "repository": "git@github.com:my-org/my-repo.git",
  "branch_configuration": "main feature/*",
  "default_branch": "main",
  "provider": {
    "id": "github",
    "webhook_url": "https://webhook.buildbox.io/deliver/SECRETWEBHOOKTOKEN",
    "settings": {
      "publish_commit_status": true,
      "build_pull_requests": true,
      "build_pull_request_forks": false,
      "build_tags": false,
      "publish_commit_status_per_step": false,
      "repository": "my-org/my-repo",
      "trigger_mode": "code"
    }
  },
  "skip_queued_branch_builds": true,
  "skip_queued_branch_builds_filter": "!main",
  "cancel_running_branch_builds": false,
  "cancel_running_branch_builds_filter": null,
  "builds_url": "https://api.buildkite.com/v2/organizations/my-great-org/pipelines/my-pipeline/builds",
  "badge_url": "https://badge.buildkite.com/58b3da999635d0ad2daae5f784e56d264343eb02526f129bfb.svg",
  "created_at": "2013-09-03T13:24:38.000Z",
  "archived_at": null,
  "scheduled_builds_count": 0,
  "running_builds_count": 0,
  "visibility": "private",
  "cluster_id": "42f1a7da-812d-4430-93d8-1cc7c33a6bcf",
  "steps": [
    {
      "type": "script",
      "name": "Test :package:",
      "command": "script/release.sh",
      "env": {"SECRET_KEY": "SECRETENVVALUE"},
      "timeout_in_minutes": null,
      "agent_query_rules": []
    },
    {"type": "waiter"},
    {"type": "script", "command": "deploy.sh"}
  ],
  "env": {"PIPELINE_SECRET": "SECRETENVVALUE"}
}`

func TestPipelineRecordDecodesPosture(t *testing.T) {
	rec := decode[pipelineRecord](t, pipelinePayload)
	assert.Equal(t, "849411f9-9e6d-4739-a0d8-e247088e9b52", rec.ID)
	assert.Equal(t, "my-pipeline", rec.Slug)
	assert.Equal(t, "https://buildkite.com/my-great-org/my-pipeline", rec.WebURL)
	assert.Equal(t, "git@github.com:my-org/my-repo.git", rec.Repository)
	assert.Equal(t, "main feature/*", *rec.BranchConfiguration)
	assert.Equal(t, "main", *rec.DefaultBranch)
	assert.Equal(t, "private", rec.Visibility)
	assert.Equal(t, "42f1a7da-812d-4430-93d8-1cc7c33a6bcf", *rec.ClusterID)
	assert.True(t, *rec.SkipQueuedBranchBuilds)
	assert.Equal(t, "!main", *rec.SkipQueuedBranchBuildsFilter)
	assert.False(t, *rec.CancelRunningBranchBuilds)
	assert.Nil(t, rec.CancelRunningBranchBuildsFilter)
	assert.Nil(t, rec.ArchivedAt)
	require.NotNil(t, rec.CreatedAt)
	assert.Equal(t, 2013, rec.CreatedAt.Year())
	require.NotNil(t, rec.Provider)
	assert.Equal(t, "github", rec.Provider.ID)
	assert.Equal(t, false, rec.Provider.Settings["build_pull_request_forks"])
	assert.Len(t, rec.Steps, 3)
}

// The webhook URL embeds a secret, and steps and pipeline env carry commands
// and values; none of them may reach a resource.
func TestPipelineRecordDropsSecrets(t *testing.T) {
	rec := decode[pipelineRecord](t, pipelinePayload)
	out, err := json.Marshal(rec)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRETWEBHOOKTOKEN")
	assert.NotContains(t, string(out), "SECRETENVVALUE")
	assert.NotContains(t, string(out), "release.sh")
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/clusters/agent-tokens (list example).
func TestClusterTokenRecordDecodesWithoutTokenValue(t *testing.T) {
	rec := decode[clusterTokenRecord](t, `{
	  "id": "b6001416-0e1e-41c6-9dbe-3d96766f451a",
	  "graphql_id": "Q2x1c3RlclRva2VuLS0tYjYwMDE0MTYtMGUxZS00MWM2LTlkYmUtM2Q5Njc2NmY0NTFh",
	  "description": "Windows agents",
	  "allowed_ip_addresses": "192.0.2.0/24",
	  "permissions": ["read_agents"],
	  "allow_all_queues": false,
	  "allowed_queue_ids": ["01885682-55a7-44f5-84f3-0402fb452e66"],
	  "expires_at": "2030-01-01T00:00:00Z",
	  "token": "SECRETAGENTTOKEN",
	  "url": "https://api.buildkite.com/v2/organizations/test/clusters/e4f44564/tokens/b6001416",
	  "created_at": "2023-05-26T04:21:41.350Z"
	}`)
	assert.Equal(t, "Windows agents", *rec.Description)
	assert.Equal(t, []any{"192.0.2.0/24"}, splitAddresses(rec.AllowedIPAddresses))
	assert.False(t, *rec.AllowAllQueues)
	assert.Equal(t, []string{"01885682-55a7-44f5-84f3-0402fb452e66"}, rec.AllowedQueueIDs)
	require.NotNil(t, rec.ExpiresAt)
	assert.Equal(t, 2030, rec.ExpiresAt.Year())
	out, err := json.Marshal(rec)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRETAGENTTOKEN")
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/agents (list example).
func TestAgentRecordDecodes(t *testing.T) {
	rec := decode[agentRecord](t, `{
	  "id": "0b461f65-e7be-4c80-888a-ef11d81fd971",
	  "name": "my-agent",
	  "connection_state": "connected",
	  "hostname": "some.server",
	  "ip_address": "144.132.19.12",
	  "user_agent": "buildkite-agent/1.0.0.0 (linux; amd64)",
	  "version": "3.71.0",
	  "os_id": "linux",
	  "arch": "amd64",
	  "queue": "default",
	  "access_token": "SECRETAGENTACCESSTOKEN",
	  "job": {"id": "j1", "command": "secret.sh"},
	  "created_at": "2015-05-09T21:05:59.874Z",
	  "connected_at": "2015-05-09T21:06:00.000Z",
	  "last_job_finished_at": null,
	  "priority": 5,
	  "meta_data": ["queue=default", "os=linux"]
	}`)
	assert.Equal(t, "3.71.0", *rec.Version)
	assert.Equal(t, "some.server", *rec.Hostname)
	assert.Equal(t, "connected", rec.ConnectionState)
	assert.Equal(t, "linux", *rec.OSID)
	assert.Equal(t, []string{"queue=default", "os=linux"}, rec.MetaData)
	assert.Equal(t, int64(5), *rec.Priority)
	assert.Nil(t, rec.Paused)
	assert.Nil(t, rec.LastJobFinishedAt)
	assert.True(t, hasJob(rec.Job))
	rec.Job = nil
	out, err := json.Marshal(rec)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRETAGENTACCESSTOKEN")
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/teams (list example),
// plus the team settings documented for the team resource.
func TestTeamRecordDecodes(t *testing.T) {
	rec := decode[teamRecord](t, `{
	  "id": "c2a1b1c3-2c5c-4d9b-8a3f-6c8e3a5a4b2c",
	  "graphql_id": "VGVhbS0tLWMyYTFiMWMz",
	  "name": "Everyone",
	  "slug": "everyone",
	  "description": "Everyone in the org",
	  "privacy": "visible",
	  "default": true,
	  "default_member_role": "member",
	  "members_can_create_pipelines": true,
	  "members_can_create_suites": false,
	  "created_at": "2023-01-01T00:00:00.000Z"
	}`)
	assert.Equal(t, "visible", rec.Privacy)
	assert.True(t, *rec.Default)
	assert.Equal(t, "member", *rec.DefaultMemberRole)
	assert.True(t, *rec.MembersCanCreatePipelines)
	assert.False(t, *rec.MembersCanCreateSuites)
	assert.Nil(t, rec.MembersCanDestroyPackages)
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/teams/members and
// https://buildkite.com/docs/apis/rest-api/teams/pipelines (list examples).
func TestTeamMembershipRecordsDecode(t *testing.T) {
	m := decode[[]teamMemberRecord](t, `[{"role":"maintainer","created_at":"2023-05-03T05:19:58.165Z","user_id":"0189e7f5-1fcd","user_name":"Jane"}]`)
	require.Len(t, m, 1)
	assert.Equal(t, "maintainer", m[0].Role)
	assert.Equal(t, "0189e7f5-1fcd", m[0].UserID)
	p := decode[[]teamPipelineRecord](t, `[{"access_level":"manage_build_and_read","created_at":"2023-05-03T05:19:58.165Z","pipeline_id":"018898a1-bf3d","pipeline_url":"https://api.buildkite.com/v2/x"}]`)
	require.Len(t, p, 1)
	assert.Equal(t, "manage_build_and_read", p[0].AccessLevel)
	assert.Equal(t, "018898a1-bf3d", p[0].PipelineID)
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/pipeline-schedules (list example).
func TestScheduleRecordReadsOnlyEnvNames(t *testing.T) {
	rec := decode[scheduleRecord](t, `{
	  "id": "8a4a7f1c-5c3b-4f7e-9a2c-1d6b2c5a9e10",
	  "label": "Nightly",
	  "cronline": "0 0 * * *",
	  "message": "Nightly build",
	  "commit": "HEAD",
	  "branch": "main",
	  "env": {"DEPLOY_KEY": "SECRETENVVALUE", "A": "1"},
	  "enabled": true,
	  "next_build_at": "2026-12-19T00:00:00.000Z",
	  "failed_message": null,
	  "failed_at": null,
	  "created_at": "2024-01-01T00:00:00.000Z"
	}`)
	assert.Equal(t, "0 0 * * *", rec.Cronline)
	assert.True(t, rec.Enabled)
	assert.Equal(t, []any{"A", "DEPLOY_KEY"}, envNames(rec.Env))
	assert.Nil(t, rec.FailedAt)
	require.NotNil(t, rec.NextBuildAt)
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/clusters and
// https://buildkite.com/docs/apis/rest-api/clusters/queues (list examples).
func TestClusterAndQueueRecordsDecode(t *testing.T) {
	c := decode[clusterRecord](t, `{
	  "id": "42f1a7da-812d-4430-93d8-1cc7c33a6bcf",
	  "graphql_id": "Q2x1c3Rlci0tLTQyZjFhN2Rh",
	  "default_queue_id": "01885682-55a7-44f5-84f3-0402fb452e66",
	  "name": "Primary cluster",
	  "description": "The primary cluster for bulk builds",
	  "emoji": ":toolbox:",
	  "color": "#A9CCE3",
	  "maintainers": {"users": [{"id": "u1"}], "teams": []},
	  "web_url": "https://buildkite.com/organizations/acme/clusters/42f1a7da",
	  "created_at": "2023-05-03T04:17:55.867Z"
	}`)
	assert.Equal(t, "01885682-55a7-44f5-84f3-0402fb452e66", *c.DefaultQueueID)
	assert.Contains(t, c.Maintainers, "users")
	q := decode[queueRecord](t, `{
	  "id": "01885682-55a7-44f5-84f3-0402fb452e66",
	  "key": "default",
	  "description": "The default queue",
	  "retry_agent_affinity": "prefer-warmest",
	  "dispatch_paused": true,
	  "dispatch_paused_at": "2023-05-04T00:00:00.000Z",
	  "dispatch_paused_note": "Paused for maintenance",
	  "created_at": "2023-05-03T04:17:55.867Z"
	}`)
	assert.Equal(t, "default", q.Key)
	assert.True(t, q.DispatchPaused)
	assert.Equal(t, "prefer-warmest", *q.RetryAgentAffinity)
	assert.Equal(t, "Paused for maintenance", *q.DispatchPausedNote)
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/access-token.
func TestAccessTokenRecordDecodes(t *testing.T) {
	rec := decode[accessTokenRecord](t, `{
	  "uuid": "b63254c0-3271-4a98-8270-7cfbd6c2f14e",
	  "scopes": ["read_build", "read_user"],
	  "description": "Read-only scanner",
	  "created_at": "2025-01-01T00:00:00Z",
	  "expires_at": "2025-07-23T06:07:42Z",
	  "user": {"name": "Jane", "email": "jane@example.com"}
	}`)
	assert.Equal(t, []string{"read_build", "read_user"}, rec.Scopes)
	require.NotNil(t, rec.ExpiresAt)
	assert.Equal(t, "jane@example.com", rec.User.Email)
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/test-engine/suites (list example).
func TestSuiteRecordDecodesOIDCPolicy(t *testing.T) {
	rec := decode[suiteRecord](t, `{
	  "id": "3e979a94-a479-4a6e-ab8d-8b6607553cb2",
	  "graphql_id": "U3VpdGUtLS0zZTk3OWE5NA==",
	  "slug": "my_suite_slug",
	  "name": "My suite name",
	  "web_url": "https://buildkite.com/organizations/my_great_org/analytics/suites/my_suite_slug",
	  "default_branch": "main",
	  "application_name": "web",
	  "oidc_policy": {"statements": [{"issuer": "https://agent.buildkite.com"}]}
	}`)
	assert.Equal(t, "my_suite_slug", rec.Slug)
	assert.Equal(t, "main", *rec.DefaultBranch)
	assert.Contains(t, rec.OIDCPolicy, "statements")
}

// Synthetic: GraphQL organization settings, shaped by the Organization type of
// https://buildkite.com/docs/apis/graphql-api; no target showed this.
func TestOrgSettingsRecordDecodes(t *testing.T) {
	rec := decode[orgSettingsRecord](t, `{
	  "public": false,
	  "membersRequireTwoFactorAuthentication": true,
	  "allowedApiIpAddresses": "192.0.2.0/24 198.51.100.7",
	  "revokeInactiveTokensAfter": "DAYS_90",
	  "sso": {"isEnabled": true}
	}`)
	assert.False(t, *rec.Public)
	assert.True(t, *rec.MembersRequireTwoFactorAuthentication)
	assert.Equal(t, []any{"192.0.2.0/24", "198.51.100.7"}, splitAddresses(rec.AllowedAPIIPAddresses))
	assert.Equal(t, "DAYS_90", *rec.RevokeInactiveTokensAfter)
	assert.True(t, *rec.SSO.IsEnabled)
}

// Synthetic: GraphQL OrganizationMember, shaped by the schema at
// https://buildkite.com/docs/apis/graphql-api; no target showed this.
func TestMemberRecordDecodes(t *testing.T) {
	rec := decode[memberRecord](t, `{
	  "uuid": "m1", "role": "ADMIN", "createdAt": "2024-01-01T00:00:00Z", "lastSeenAt": null,
	  "sso": {"mode": "OPTIONAL"},
	  "security": {"twoFactorEnabled": false, "passwordProtected": true},
	  "user": {"uuid": "u1", "name": "Jane", "email": "jane@example.com"}
	}`)
	assert.Equal(t, "ADMIN", rec.Role)
	assert.Equal(t, "OPTIONAL", *rec.SSO.Mode)
	assert.False(t, *rec.Security.TwoFactorEnabled)
	assert.True(t, *rec.Security.PasswordProtected)
	assert.Nil(t, rec.LastSeenAt)
	assert.Equal(t, "u1", rec.User.UUID)
}

// Synthetic: GraphQL Rule, shaped by the schema at
// https://buildkite.com/docs/apis/graphql-api; no target showed this.
func TestRuleRecordDecodes(t *testing.T) {
	rec := decode[ruleRecord](t, `{
	  "uuid": "r1", "type": "pipeline.trigger_build.pipeline", "description": null,
	  "document": "{\"rule\":\"pipeline.trigger_build.pipeline\",\"value\":{\"source_pipeline\":\"s1\",\"target_pipeline\":\"t1\"}}",
	  "effect": "ALLOW", "action": "TRIGGER_BUILD", "sourceType": "PIPELINE", "targetType": "PIPELINE",
	  "source": {"uuid": "s1"}, "target": {"uuid": "t1"}
	}`)
	assert.Equal(t, "TRIGGER_BUILD", *rec.Action)
	assert.Equal(t, "s1", rec.Source.UUID)
	assert.Equal(t, "t1", rec.Target.UUID)
	doc, err := decodeDocument(rec.Document)
	require.NoError(t, err)
	assert.Equal(t, "pipeline.trigger_build.pipeline", doc["rule"])
}
