// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"time"
)

// The records below decode Buildkite API responses. They name only the fields
// the provider exposes: token values, webhook URLs, environment variable
// values, and step commands are left out on purpose, so they are never held
// in a resource.

// orgRecord is GET /v2/organizations/{org}.
type orgRecord struct {
	ID        string     `json:"id"`
	GraphQLID string     `json:"graphql_id"`
	WebURL    string     `json:"web_url"`
	Name      string     `json:"name"`
	Slug      string     `json:"slug"`
	CreatedAt *time.Time `json:"created_at"`
}

// pipelineRecord is one entry of GET /v2/organizations/{org}/pipelines.
type pipelineRecord struct {
	ID                              string            `json:"id"`
	GraphQLID                       string            `json:"graphql_id"`
	WebURL                          string            `json:"web_url"`
	Name                            string            `json:"name"`
	Slug                            string            `json:"slug"`
	Description                     *string           `json:"description"`
	Repository                      string            `json:"repository"`
	DefaultBranch                   *string           `json:"default_branch"`
	BranchConfiguration             *string           `json:"branch_configuration"`
	SkipQueuedBranchBuilds          *bool             `json:"skip_queued_branch_builds"`
	SkipQueuedBranchBuildsFilter    *string           `json:"skip_queued_branch_builds_filter"`
	CancelRunningBranchBuilds       *bool             `json:"cancel_running_branch_builds"`
	CancelRunningBranchBuildsFilter *string           `json:"cancel_running_branch_builds_filter"`
	ClusterID                       *string           `json:"cluster_id"`
	Visibility                      string            `json:"visibility"`
	Tags                            []string          `json:"tags"`
	Provider                        *pipelineProvider `json:"provider"`
	Steps                           []pipelineStep    `json:"steps"`
	DefaultCommandStepTimeout       *int64            `json:"default_command_step_timeout"`
	MaximumCommandStepTimeout       *int64            `json:"maximum_command_step_timeout"`
	CreatedAt                       *time.Time        `json:"created_at"`
	ArchivedAt                      *time.Time        `json:"archived_at"`
}

// pipelineProvider is the source provider of a pipeline. The webhook URL the
// API also returns embeds a secret and is not decoded.
type pipelineProvider struct {
	ID       string         `json:"id"`
	Settings map[string]any `json:"settings"`
}

// pipelineStep carries only the type of a step. Commands, plugins and
// environment variables are not decoded.
type pipelineStep struct {
	Type string `json:"type"`
}

// teamRecord is one entry of GET /v2/organizations/{org}/teams.
type teamRecord struct {
	ID                          string     `json:"id"`
	GraphQLID                   string     `json:"graphql_id"`
	Name                        string     `json:"name"`
	Slug                        string     `json:"slug"`
	Description                 *string    `json:"description"`
	Privacy                     string     `json:"privacy"`
	Default                     *bool      `json:"default"`
	DefaultMemberRole           *string    `json:"default_member_role"`
	MembersCanCreatePipelines   *bool      `json:"members_can_create_pipelines"`
	MembersCanCreateSuites      *bool      `json:"members_can_create_suites"`
	MembersCanCreateRegistries  *bool      `json:"members_can_create_registries"`
	MembersCanDestroyRegistries *bool      `json:"members_can_destroy_registries"`
	MembersCanDestroyPackages   *bool      `json:"members_can_destroy_packages"`
	CreatedAt                   *time.Time `json:"created_at"`
}

// teamMemberRecord is one entry of GET .../teams/{team}/members.
type teamMemberRecord struct {
	UserID    string     `json:"user_id"`
	UserName  string     `json:"user_name"`
	Role      string     `json:"role"`
	CreatedAt *time.Time `json:"created_at"`
}

// teamPipelineRecord is one entry of GET .../teams/{team}/pipelines.
type teamPipelineRecord struct {
	PipelineID  string     `json:"pipeline_id"`
	AccessLevel string     `json:"access_level"`
	CreatedAt   *time.Time `json:"created_at"`
}

// scheduleRecord is one entry of GET .../pipelines/{pipeline}/schedules. Env
// is decoded as raw values so only its keys are read.
type scheduleRecord struct {
	ID            string                     `json:"id"`
	Label         string                     `json:"label"`
	Cronline      string                     `json:"cronline"`
	Message       *string                    `json:"message"`
	Commit        *string                    `json:"commit"`
	Branch        *string                    `json:"branch"`
	Env           map[string]json.RawMessage `json:"env"`
	Enabled       bool                       `json:"enabled"`
	NextBuildAt   *time.Time                 `json:"next_build_at"`
	FailedMessage *string                    `json:"failed_message"`
	FailedAt      *time.Time                 `json:"failed_at"`
	CreatedAt     *time.Time                 `json:"created_at"`
}

// clusterRecord is one entry of GET /v2/organizations/{org}/clusters.
type clusterRecord struct {
	ID             string         `json:"id"`
	GraphQLID      string         `json:"graphql_id"`
	DefaultQueueID *string        `json:"default_queue_id"`
	Name           string         `json:"name"`
	Description    *string        `json:"description"`
	Emoji          *string        `json:"emoji"`
	Color          *string        `json:"color"`
	WebURL         string         `json:"web_url"`
	CreatedAt      *time.Time     `json:"created_at"`
	Maintainers    map[string]any `json:"maintainers"`
}

// queueRecord is one entry of GET .../clusters/{cluster}/queues.
type queueRecord struct {
	ID                 string     `json:"id"`
	GraphQLID          string     `json:"graphql_id"`
	Key                string     `json:"key"`
	Description        *string    `json:"description"`
	WebURL             string     `json:"web_url"`
	RetryAgentAffinity *string    `json:"retry_agent_affinity"`
	DispatchPaused     bool       `json:"dispatch_paused"`
	DispatchPausedAt   *time.Time `json:"dispatch_paused_at"`
	DispatchPausedNote *string    `json:"dispatch_paused_note"`
	CreatedAt          *time.Time `json:"created_at"`
}

// clusterTokenRecord is one entry of GET .../clusters/{cluster}/tokens. The
// token value is not decoded.
type clusterTokenRecord struct {
	ID                 string     `json:"id"`
	GraphQLID          string     `json:"graphql_id"`
	Description        *string    `json:"description"`
	AllowedIPAddresses *string    `json:"allowed_ip_addresses"`
	AllowAllQueues     *bool      `json:"allow_all_queues"`
	AllowedQueueIDs    []string   `json:"allowed_queue_ids"`
	ExpiresAt          *time.Time `json:"expires_at"`
	CreatedAt          *time.Time `json:"created_at"`
}

// agentRecord is one entry of GET /v2/organizations/{org}/agents. The access
// token the API may return is not decoded, and the running job is read only
// to tell whether there is one.
type agentRecord struct {
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	ConnectionState   string          `json:"connection_state"`
	Hostname          *string         `json:"hostname"`
	IPAddress         *string         `json:"ip_address"`
	UserAgent         *string         `json:"user_agent"`
	Version           *string         `json:"version"`
	OSID              *string         `json:"os_id"`
	Arch              *string         `json:"arch"`
	MetaData          []string        `json:"meta_data"`
	Priority          *int64          `json:"priority"`
	Paused            *bool           `json:"paused"`
	Job               json.RawMessage `json:"job"`
	CreatedAt         *time.Time      `json:"created_at"`
	ConnectedAt       *time.Time      `json:"connected_at"`
	LastJobFinishedAt *time.Time      `json:"last_job_finished_at"`
}

// accessTokenRecord is GET /v2/access-token.
type accessTokenRecord struct {
	UUID        string     `json:"uuid"`
	Scopes      []string   `json:"scopes"`
	Description *string    `json:"description"`
	CreatedAt   *time.Time `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at"`
	User        *struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"user"`
}

// suiteRecord is one entry of GET /v2/analytics/organizations/{org}/suites.
type suiteRecord struct {
	ID              string         `json:"id"`
	GraphQLID       string         `json:"graphql_id"`
	Slug            string         `json:"slug"`
	Name            string         `json:"name"`
	WebURL          string         `json:"web_url"`
	DefaultBranch   *string        `json:"default_branch"`
	ApplicationName *string        `json:"application_name"`
	OIDCPolicy      map[string]any `json:"oidc_policy"`
}

// GraphQL records.

// orgSettingsRecord holds the organization settings only GraphQL exposes.
type orgSettingsRecord struct {
	Public                                *bool   `json:"public"`
	MembersRequireTwoFactorAuthentication *bool   `json:"membersRequireTwoFactorAuthentication"`
	AllowedAPIIPAddresses                 *string `json:"allowedApiIpAddresses"`
	RevokeInactiveTokensAfter             *string `json:"revokeInactiveTokensAfter"`
	SSO                                   *struct {
		IsEnabled *bool `json:"isEnabled"`
	} `json:"sso"`
}

type ssoProviderRecord struct {
	UUID                   string     `json:"uuid"`
	Type                   string     `json:"type"`
	State                  string     `json:"state"`
	CreatedAt              *time.Time `json:"createdAt"`
	EmailDomain            *string    `json:"emailDomain"`
	EmailDomainVerifiedAt  *time.Time `json:"emailDomainVerifiedAt"`
	SessionDurationInHours *int64     `json:"sessionDurationInHours"`
	PinSessionToIPAddress  *bool      `json:"pinSessionToIpAddress"`
	EnabledAt              *time.Time `json:"enabledAt"`
	DisabledAt             *time.Time `json:"disabledAt"`
}

type memberRecord struct {
	UUID       string     `json:"uuid"`
	Role       string     `json:"role"`
	CreatedAt  *time.Time `json:"createdAt"`
	LastSeenAt *time.Time `json:"lastSeenAt"`
	SSO        *struct {
		Mode *string `json:"mode"`
	} `json:"sso"`
	Security *struct {
		TwoFactorEnabled  *bool `json:"twoFactorEnabled"`
		PasswordProtected *bool `json:"passwordProtected"`
	} `json:"security"`
	User *struct {
		UUID  string `json:"uuid"`
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"user"`
}

type agentTokenRecord struct {
	UUID          string     `json:"uuid"`
	Description   *string    `json:"description"`
	Public        *bool      `json:"public"`
	CreatedAt     *time.Time `json:"createdAt"`
	RevokedAt     *time.Time `json:"revokedAt"`
	RevokedReason *string    `json:"revokedReason"`
}

type apiAccessTokenRecord struct {
	UUID           string     `json:"uuid"`
	Description    *string    `json:"description"`
	Scopes         []string   `json:"scopes"`
	ExpiresAt      *time.Time `json:"expiresAt"`
	CreatedAt      *time.Time `json:"createdAt"`
	LastAccessedAt *time.Time `json:"lastAccessedAt"`
	IPAddress      *string    `json:"ipAddress"`
	Owner          *struct {
		UUID string `json:"uuid"`
	} `json:"owner"`
}

// agentPlacementRecord is one agent of agentPlacementsQuery.
type agentPlacementRecord struct {
	UUID         string `json:"uuid"`
	ClusterQueue *struct {
		UUID    string `json:"uuid"`
		Cluster *struct {
			UUID string `json:"uuid"`
		} `json:"cluster"`
	} `json:"clusterQueue"`
}

type ruleRecord struct {
	UUID        string          `json:"uuid"`
	Type        string          `json:"type"`
	Description *string         `json:"description"`
	Document    json.RawMessage `json:"document"`
	Effect      *string         `json:"effect"`
	Action      *string         `json:"action"`
	SourceType  *string         `json:"sourceType"`
	TargetType  *string         `json:"targetType"`
	Source      *struct {
		UUID string `json:"uuid"`
	} `json:"source"`
	Target *struct {
		UUID string `json:"uuid"`
	} `json:"target"`
}
