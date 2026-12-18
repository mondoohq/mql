// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import "time"

// The types below decode the PlanetScale API v1 responses
// (https://api.planetscale.com/v1/openapi-spec). They declare only the
// metadata the provider exposes. Credential material that the API returns on
// create (a password's plain_text, a role's password, a service token's token
// and plain_text_refresh_token) has no field here, so it can never be decoded
// into the provider's memory.

// Organization is GET /organizations/{organization}.
type Organization struct {
	ID                                        string         `json:"id"`
	Name                                      string         `json:"name"`
	Plan                                      string         `json:"plan"`
	CreatedAt                                 *time.Time     `json:"created_at"`
	UpdatedAt                                 *time.Time     `json:"updated_at"`
	SSO                                       bool           `json:"sso"`
	SSODirectory                              bool           `json:"sso_directory"`
	SSOPortalURL                              *string        `json:"sso_portal_url"`
	IdpManagedRoles                           bool           `json:"idp_managed_roles"`
	SingleTenancy                             bool           `json:"single_tenancy"`
	ManagedTenancy                            bool           `json:"managed_tenancy"`
	DatabaseCount                             int64          `json:"database_count"`
	AllowLLMUsage                             bool           `json:"allow_llm_usage"`
	LLMUsageBlocked                           bool           `json:"llm_usage_blocked"`
	MCPAccessLevel                            string         `json:"mcp_access_level"`
	MultipleAdminsRequiredForDatabaseDeletion bool           `json:"multiple_admins_required_for_database_deletion"`
	Features                                  map[string]any `json:"features"`
}

// Region is the region object embedded in databases, branches and passwords.
type Region struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	DisplayName string `json:"display_name"`
	Provider    string `json:"provider"`
	Location    string `json:"location"`
	Enabled     bool   `json:"enabled"`
	Tenancy     string `json:"tenancy"`
}

// Actor is the creator of an object.
type Actor struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
}

// Database is an item of GET /organizations/{organization}/databases.
type Database struct {
	ID                                string     `json:"id"`
	Name                              string     `json:"name"`
	Kind                              string     `json:"kind"`
	State                             string     `json:"state"`
	Plan                              string     `json:"plan"`
	Ready                             bool       `json:"ready"`
	Sharded                           bool       `json:"sharded"`
	Region                            *Region    `json:"region"`
	DefaultBranch                     string     `json:"default_branch"`
	RequireApprovalForDeploy          bool       `json:"require_approval_for_deploy"`
	AllowDataBranching                bool       `json:"allow_data_branching"`
	RestrictBranchRegion              bool       `json:"restrict_branch_region"`
	InsightsEnabled                   bool       `json:"insights_enabled"`
	InsightsRawQueries                bool       `json:"insights_raw_queries"`
	ProductionBranchWebConsole        bool       `json:"production_branch_web_console"`
	MultipleAdminsRequiredForDeletion bool       `json:"multiple_admins_required_for_deletion"`
	DeletionProtected                 bool       `json:"deletion_protected"`
	ForeignKeysEnabled                bool       `json:"foreign_keys_enabled"`
	AutomaticMigrations               *bool      `json:"automatic_migrations"`
	MigrationFramework                *string    `json:"migration_framework"`
	MigrationTableName                *string    `json:"migration_table_name"`
	EncryptionKeyID                   *string    `json:"encryption_key_id"`
	BranchesCount                     int64      `json:"branches_count"`
	ProductionBranchesCount           int64      `json:"production_branches_count"`
	DevelopmentBranchesCount          int64      `json:"development_branches_count"`
	HTMLURL                           string     `json:"html_url"`
	CreatedAt                         *time.Time `json:"created_at"`
	UpdatedAt                         *time.Time `json:"updated_at"`
	SchemaLastUpdatedAt               *time.Time `json:"schema_last_updated_at"`
}

// Branch is an item of GET .../databases/{database}/branches.
type Branch struct {
	ID                      string     `json:"id"`
	Name                    string     `json:"name"`
	Kind                    string     `json:"kind"`
	State                   string     `json:"state"`
	Ready                   bool       `json:"ready"`
	Production              bool       `json:"production"`
	SafeMigrations          bool       `json:"safe_migrations"`
	DeletionProtected       bool       `json:"deletion_protected"`
	ParentBranch            *string    `json:"parent_branch"`
	Region                  *Region    `json:"region"`
	ClusterName             string     `json:"cluster_name"`
	Sharded                 bool       `json:"sharded"`
	ShardCount              *int64     `json:"shard_count"`
	Metal                   bool       `json:"metal"`
	DirectVtgate            *bool      `json:"direct_vtgate"`
	PrivateEdgeConnectivity bool       `json:"private_edge_connectivity"`
	HasReplicas             bool       `json:"has_replicas"`
	HasReadOnlyReplicas     bool       `json:"has_read_only_replicas"`
	EncryptionKeyID         *string    `json:"encryption_key_id"`
	HTMLURL                 string     `json:"html_url"`
	CreatedAt               *time.Time `json:"created_at"`
	UpdatedAt               *time.Time `json:"updated_at"`
	SchemaLastUpdatedAt     *time.Time `json:"schema_last_updated_at"`
}

// Password is an item of GET .../branches/{branch}/passwords. The API's
// plain_text field is deliberately not declared.
type Password struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Role           string     `json:"role"`
	CIDRs          []string   `json:"cidrs"`
	Username       string     `json:"username"`
	AccessHostURL  string     `json:"access_host_url"`
	Region         *Region    `json:"region"`
	Actor          *Actor     `json:"actor"`
	CreatedAt      *time.Time `json:"created_at"`
	ExpiresAt      *time.Time `json:"expires_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
	Expired        bool       `json:"expired"`
	TTLSeconds     *int64     `json:"ttl_seconds"`
	Replica        bool       `json:"replica"`
	ReadOnlyRegion bool       `json:"read_only_region"`
	Renewable      bool       `json:"renewable"`
	DirectVtgate   bool       `json:"direct_vtgate"`
}

// BranchRole is an item of GET .../branches/{branch}/roles (PostgreSQL). The
// API's password field is deliberately not declared.
type BranchRole struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Username        string     `json:"username"`
	DatabaseName    string     `json:"database_name"`
	AccessHostURL   string     `json:"access_host_url"`
	Default         bool       `json:"default"`
	Ready           bool       `json:"ready"`
	Expired         bool       `json:"expired"`
	TTL             *int64     `json:"ttl"`
	InheritedRoles  []string   `json:"inherited_roles"`
	WithReplication bool       `json:"with_replication"`
	Actor           *Actor     `json:"actor"`
	CreatedAt       *time.Time `json:"created_at"`
	UpdatedAt       *time.Time `json:"updated_at"`
	ExpiresAt       *time.Time `json:"expires_at"`
	DisabledAt      *time.Time `json:"disabled_at"`
}

// BackupPolicy is an item of GET .../databases/{database}/backup-policies.
type BackupPolicy struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	DisplayName    string     `json:"display_name"`
	Target         string     `json:"target"`
	RetentionValue int64      `json:"retention_value"`
	RetentionUnit  string     `json:"retention_unit"`
	FrequencyValue int64      `json:"frequency_value"`
	FrequencyUnit  string     `json:"frequency_unit"`
	ScheduleTime   *string    `json:"schedule_time"`
	ScheduleDay    *int64     `json:"schedule_day"`
	ScheduleWeek   *int64     `json:"schedule_week"`
	Required       bool       `json:"required"`
	CreatedAt      *time.Time `json:"created_at"`
	UpdatedAt      *time.Time `json:"updated_at"`
	LastRanAt      *time.Time `json:"last_ran_at"`
	NextRunAt      *time.Time `json:"next_run_at"`
}

// IPRestriction is an item of GET .../databases/{database}/cidrs (PostgreSQL).
type IPRestriction struct {
	ID string `json:"id"`
	// DatabaseName is the PostgreSQL database the rule matches. The API calls
	// it "schema", but it holds a database name, not a schema within one.
	DatabaseName string     `json:"schema"`
	Role         string     `json:"role"`
	CIDRs        []string   `json:"cidrs"`
	Description  *string    `json:"description"`
	CreatedAt    *time.Time `json:"created_at"`
	UpdatedAt    *time.Time `json:"updated_at"`
}

// DeployRequest is an item of GET .../databases/{database}/deploy-requests.
type DeployRequest struct {
	ID              string     `json:"id"`
	Number          int64      `json:"number"`
	Branch          string     `json:"branch"`
	BranchID        string     `json:"branch_id"`
	BranchDeleted   bool       `json:"branch_deleted"`
	IntoBranch      string     `json:"into_branch"`
	Approved        bool       `json:"approved"`
	State           string     `json:"state"`
	DeploymentState string     `json:"deployment_state"`
	HTMLURL         string     `json:"html_url"`
	CreatedAt       *time.Time `json:"created_at"`
	UpdatedAt       *time.Time `json:"updated_at"`
	ClosedAt        *time.Time `json:"closed_at"`
	DeployedAt      *time.Time `json:"deployed_at"`
}

// Member is an item of GET /organizations/{organization}/members.
type Member struct {
	ID        string     `json:"id"`
	Role      string     `json:"role"`
	CreatedAt *time.Time `json:"created_at"`
	UpdatedAt *time.Time `json:"updated_at"`
	User      MemberUser `json:"user"`
}

// MemberUser is the user embedded in a membership.
type MemberUser struct {
	ID                      string  `json:"id"`
	Name                    *string `json:"name"`
	Email                   string  `json:"email"`
	TwoFactorAuthConfigured bool    `json:"two_factor_auth_configured"`
	SSO                     *bool   `json:"sso"`
	Managed                 *bool   `json:"managed"`
	DirectoryManaged        *bool   `json:"directory_managed"`
	EmailVerified           *bool   `json:"email_verified"`
}

// ServiceToken is an item of GET /organizations/{organization}/service-tokens.
// The API's token and plain_text_refresh_token fields are deliberately not
// declared.
type ServiceToken struct {
	ID               string               `json:"id"`
	Name             *string              `json:"name"`
	DisplayName      string               `json:"display_name"`
	CIDRs            []string             `json:"cidrs"`
	CreatedAt        *time.Time           `json:"created_at"`
	UpdatedAt        *time.Time           `json:"updated_at"`
	ExpiresAt        *time.Time           `json:"expires_at"`
	LastUsedAt       *time.Time           `json:"last_used_at"`
	LastUsedIP       *string              `json:"last_used_ip"`
	LastUsedLocation *string              `json:"last_used_location"`
	ActorID          *string              `json:"actor_id"`
	ActorDisplayName *string              `json:"actor_display_name"`
	ActorType        *string              `json:"actor_type"`
	Accesses         []ServiceTokenAccess `json:"service_token_accesses"`
}

// ServiceTokenAccess is one grant of a service token.
type ServiceTokenAccess struct {
	ID           string `json:"id"`
	Access       string `json:"access"`
	Description  string `json:"description"`
	ResourceID   string `json:"resource_id"`
	ResourceName string `json:"resource_name"`
	ResourceType string `json:"resource_type"`
}

// AuditLogEntry is an item of GET /organizations/{organization}/audit-log.
type AuditLogEntry struct {
	ID                   string     `json:"id"`
	Action               string     `json:"action"`
	AuditAction          string     `json:"audit_action"`
	ActorID              *string    `json:"actor_id"`
	ActorType            *string    `json:"actor_type"`
	ActorDisplayName     string     `json:"actor_display_name"`
	AuditableID          *string    `json:"auditable_id"`
	AuditableType        *string    `json:"auditable_type"`
	AuditableDisplayName string     `json:"auditable_display_name"`
	TargetID             *string    `json:"target_id"`
	TargetType           *string    `json:"target_type"`
	TargetDisplayName    *string    `json:"target_display_name"`
	RemoteIP             *string    `json:"remote_ip"`
	Location             *string    `json:"location"`
	CreatedAt            *time.Time `json:"created_at"`
}
