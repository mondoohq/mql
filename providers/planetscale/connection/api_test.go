// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures below are built from the response schemas in the vendor's
// OpenAPI document. No live PlanetScale account was available.

func TestOrganizationDecodes(t *testing.T) {
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (get_organization).
	raw := `{
		"id": "o1", "name": "acme", "plan": "scaler_pro",
		"created_at": "2024-03-01T10:00:00.000Z", "updated_at": "2026-11-02T08:30:00.000Z",
		"sso": true, "sso_directory": false, "sso_portal_url": null,
		"idp_managed_roles": true, "single_tenancy": false, "managed_tenancy": false,
		"database_count": 3, "allow_llm_usage": false, "llm_usage_blocked": true,
		"mcp_access_level": "read_only",
		"multiple_admins_required_for_database_deletion": true,
		"features": {"insights": true}
	}`
	var org Organization
	require.NoError(t, json.Unmarshal([]byte(raw), &org))
	assert.Equal(t, "acme", org.Name)
	assert.Equal(t, "scaler_pro", org.Plan)
	assert.True(t, org.SSO)
	assert.False(t, org.SSODirectory)
	assert.Nil(t, org.SSOPortalURL)
	assert.True(t, org.IdpManagedRoles)
	assert.Equal(t, int64(3), org.DatabaseCount)
	assert.True(t, org.LLMUsageBlocked)
	assert.Equal(t, "read_only", org.MCPAccessLevel)
	assert.True(t, org.MultipleAdminsRequiredForDatabaseDeletion)
	require.NotNil(t, org.CreatedAt)
	assert.Equal(t, 2024, org.CreatedAt.Year())
}

func TestDatabaseDecodes(t *testing.T) {
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (get_database).
	raw := `{
		"id": "db1", "name": "app", "kind": "mysql", "state": "ready", "plan": "scaler_pro",
		"ready": true, "sharded": false, "default_branch": "main",
		"region": {"id": "r1", "slug": "us-east", "display_name": "AWS us-east-1", "provider": "AWS", "location": "Ashburn, Virginia", "enabled": true, "tenancy": "managed"},
		"require_approval_for_deploy": true, "allow_data_branching": false,
		"restrict_branch_region": true, "insights_enabled": true, "insights_raw_queries": false,
		"production_branch_web_console": false, "multiple_admins_required_for_deletion": true,
		"deletion_protected": true, "foreign_keys_enabled": true, "automatic_migrations": null,
		"migration_framework": "rails", "migration_table_name": null, "encryption_key_id": null,
		"branches_count": 4, "production_branches_count": 1, "development_branches_count": 3,
		"created_at": "2024-03-01T10:00:00.000Z", "schema_last_updated_at": null
	}`
	var db Database
	require.NoError(t, json.Unmarshal([]byte(raw), &db))
	assert.Equal(t, "mysql", db.Kind)
	assert.Equal(t, "main", db.DefaultBranch)
	assert.True(t, db.RequireApprovalForDeploy)
	assert.False(t, db.AllowDataBranching)
	assert.True(t, db.RestrictBranchRegion)
	assert.True(t, db.InsightsEnabled)
	assert.False(t, db.InsightsRawQueries)
	assert.True(t, db.MultipleAdminsRequiredForDeletion)
	assert.True(t, db.DeletionProtected)
	assert.Nil(t, db.AutomaticMigrations, "absent automatic_migrations stays null, not false")
	require.NotNil(t, db.MigrationFramework)
	assert.Equal(t, "rails", *db.MigrationFramework)
	assert.Nil(t, db.SchemaLastUpdatedAt, "absent timestamp stays null, not year 1")
	require.NotNil(t, db.Region)
	assert.Equal(t, "us-east", db.Region.Slug)
	assert.Equal(t, "managed", db.Region.Tenancy)
	assert.Equal(t, int64(1), db.ProductionBranchesCount)
}

func TestBranchDecodes(t *testing.T) {
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (list_branches).
	raw := `{
		"id": "b1", "name": "dev", "kind": "mysql", "state": "ready", "ready": true,
		"production": false, "safe_migrations": true, "deletion_protected": false,
		"parent_branch": "main", "cluster_name": "PS_10", "sharded": false, "shard_count": null,
		"metal": false, "direct_vtgate": null, "private_edge_connectivity": true,
		"has_replicas": true, "has_read_only_replicas": false
	}`
	var b Branch
	require.NoError(t, json.Unmarshal([]byte(raw), &b))
	assert.True(t, b.SafeMigrations)
	assert.False(t, b.Production)
	require.NotNil(t, b.ParentBranch)
	assert.Equal(t, "main", *b.ParentBranch)
	assert.Equal(t, "PS_10", b.ClusterName)
	assert.Nil(t, b.ShardCount)
	assert.Nil(t, b.DirectVtgate)
	assert.True(t, b.PrivateEdgeConnectivity)
}

func TestPasswordDecodesMetadataNotSecret(t *testing.T) {
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (list_passwords). The
	// list answer carries plain_text as null; a non-null value is used here to
	// prove the decoder never keeps it.
	raw := `{
		"id": "pw1", "name": "ci", "role": "admin", "cidrs": ["10.0.0.0/8"],
		"username": "u1", "access_host_url": "aws.connect.psdb.cloud",
		"plain_text": "NOT-RETAINED-MARKER",
		"created_at": "2026-01-01T00:00:00.000Z", "expires_at": null,
		"last_used_at": "2026-12-01T12:00:00.000Z", "expired": false, "ttl_seconds": null,
		"replica": false, "read_only_region": false, "renewable": false, "direct_vtgate": false,
		"region": {"slug": "eu-west"},
		"actor": {"id": "u1", "display_name": "Admin", "avatar_url": "https://example.com/a.png"}
	}`
	var p Password
	require.NoError(t, json.Unmarshal([]byte(raw), &p))
	assert.Equal(t, "admin", p.Role)
	assert.Equal(t, []string{"10.0.0.0/8"}, p.CIDRs)
	assert.Nil(t, p.ExpiresAt, "a password without expiry reads null")
	assert.Nil(t, p.TTLSeconds)
	require.NotNil(t, p.LastUsedAt)
	require.NotNil(t, p.Actor)
	assert.Equal(t, "u1", p.Actor.ID)
	assert.Equal(t, "Admin", p.Actor.DisplayName)

	out, err := json.Marshal(p)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "NOT-RETAINED-MARKER")
}

func TestBranchRoleDecodesMetadataNotSecret(t *testing.T) {
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (list_roles).
	raw := `{
		"id": "r1", "name": "app", "database_name": "postgres",
		"password": "NOT-RETAINED-MARKER", "default": false, "ready": true,
		"expired": false, "ttl": 3600, "inherited_roles": ["pg_read_all_data"],
		"with_replication": true, "expires_at": "2027-01-01T00:00:00.000Z", "disabled_at": null
	}`
	var r BranchRole
	require.NoError(t, json.Unmarshal([]byte(raw), &r))
	assert.Equal(t, []string{"pg_read_all_data"}, r.InheritedRoles)
	assert.True(t, r.WithReplication)
	require.NotNil(t, r.TTL)
	assert.Equal(t, int64(3600), *r.TTL)
	assert.Nil(t, r.DisabledAt)

	out, err := json.Marshal(r)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "NOT-RETAINED-MARKER")
}

func TestServiceTokenDecodesAccessesNotSecret(t *testing.T) {
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (get_service_token).
	raw := `{
		"id": "st1", "name": null, "display_name": "deploy bot", "cidrs": [],
		"token": "NOT-RETAINED-MARKER", "plain_text_refresh_token": "NOT-RETAINED-MARKER",
		"expires_at": null, "last_used_at": "2026-12-10T09:00:00.000Z", "last_used_ip": "203.0.113.7",
		"service_token_accesses": [
			{"id": "a1", "access": "read_branch", "description": "Read a branch",
			 "resource_id": "db1", "resource_name": "app", "resource_type": "Database"}
		]
	}`
	var st ServiceToken
	require.NoError(t, json.Unmarshal([]byte(raw), &st))
	assert.Nil(t, st.Name)
	assert.Nil(t, st.ExpiresAt)
	require.Len(t, st.Accesses, 1)
	assert.Equal(t, "read_branch", st.Accesses[0].Access)
	assert.Equal(t, "Database", st.Accesses[0].ResourceType)

	out, err := json.Marshal(st)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "NOT-RETAINED-MARKER")
}

func TestServiceTokenNullAccessesStayNil(t *testing.T) {
	// Synthetic: the list answer may carry service_token_accesses as null; the
	// resource then reads the token on its own, so nil must differ from empty.
	var st ServiceToken
	require.NoError(t, json.Unmarshal([]byte(`{"id":"st1","service_token_accesses":null}`), &st))
	assert.Nil(t, st.Accesses)
	require.NoError(t, json.Unmarshal([]byte(`{"id":"st1","service_token_accesses":[]}`), &st))
	assert.NotNil(t, st.Accesses)
}

func TestMemberDecodesTwoFactor(t *testing.T) {
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (list_organization_members).
	raw := `{"id": "m1", "role": "admin", "user": {"id": "u1", "name": null, "email": "a@example.com",
		"two_factor_auth_configured": false, "sso": true, "managed": null}}`
	var m Member
	require.NoError(t, json.Unmarshal([]byte(raw), &m))
	assert.Equal(t, "admin", m.Role)
	assert.False(t, m.User.TwoFactorAuthConfigured)
	require.NotNil(t, m.User.SSO)
	assert.True(t, *m.User.SSO)
	assert.Nil(t, m.User.Managed)
	assert.Nil(t, m.User.Name)
}

func TestBackupPolicyAndDeployRequestDecode(t *testing.T) {
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (list_backup_policies, list_deploy_requests).
	var p BackupPolicy
	require.NoError(t, json.Unmarshal([]byte(`{"id":"bp1","target":"production","retention_value":2,
		"retention_unit":"day","frequency_value":12,"frequency_unit":"hour","schedule_day":null,"required":true}`), &p))
	assert.Equal(t, "production", p.Target)
	assert.Equal(t, int64(12), p.FrequencyValue)
	assert.True(t, p.Required)
	assert.Nil(t, p.ScheduleDay)

	var d DeployRequest
	require.NoError(t, json.Unmarshal([]byte(`{"id":"dr1","number":7,"branch":"feat","branch_id":"b7","branch_deleted":true,
		"into_branch":"main","approved":false,"state":"closed","deployment_state":"complete",
		"deployed_at":"2026-12-01T00:00:00.000Z"}`), &d))
	assert.Equal(t, int64(7), d.Number)
	assert.Equal(t, "b7", d.BranchID)
	assert.True(t, d.BranchDeleted)
	assert.False(t, d.Approved)
	require.NotNil(t, d.DeployedAt)
}

func TestIPRestrictionDecodesSchemaAsDatabaseName(t *testing.T) {
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (GET .../databases/{database}/cidrs);
	// the API names the database the rule matches "schema".
	raw := `{"id":"ip1","schema":"orders","role":"app","cidrs":["198.51.100.0/24"],"description":null}`
	var r IPRestriction
	require.NoError(t, json.Unmarshal([]byte(raw), &r))
	assert.Equal(t, "orders", r.DatabaseName)
	assert.Equal(t, "app", r.Role)
	assert.Equal(t, []string{"198.51.100.0/24"}, r.CIDRs)
	assert.Nil(t, r.Description)
}
