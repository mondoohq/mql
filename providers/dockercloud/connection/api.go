// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"time"

	"github.com/rs/zerolog/log"
)

// Time decodes a Docker Hub timestamp. Null, an empty string, or a value that
// does not parse leave it unset, so one malformed date does not fail the
// record that carries it.
type Time struct {
	T *time.Time
}

func (t *Time) UnmarshalJSON(b []byte) error {
	t.T = nil
	if bytes.Equal(b, []byte("null")) {
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil || s == "" {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil
	}
	t.T = &parsed
	return nil
}

// Org is an organization's profile.
type Org struct {
	ID         string `json:"id"`
	Orgname    string `json:"orgname"`
	FullName   string `json:"full_name"`
	Location   string `json:"location"`
	Company    string `json:"company"`
	DateJoined Time   `json:"date_joined"`
}

// OrgMember is a member of an organization.
type OrgMember struct {
	ID             string   `json:"id"`
	Username       string   `json:"username"`
	FullName       string   `json:"full_name"`
	Email          string   `json:"email"`
	Type           string   `json:"type"`
	Role           string   `json:"role"`
	Groups         []string `json:"groups"`
	IsGuest        bool     `json:"is_guest"`
	DateJoined     Time     `json:"date_joined"`
	LastLoggedInAt Time     `json:"last_logged_in_at"`
	LastSeenAt     Time     `json:"last_seen_at"`
}

// OrgInvite is a pending invitation to an organization.
type OrgInvite struct {
	ID              string `json:"id"`
	InviterUsername string `json:"inviter_username"`
	Invitee         string `json:"invitee"`
	Org             string `json:"org"`
	Team            string `json:"team"`
	Role            string `json:"role"`
	CreatedAt       Time   `json:"created_at"`
}

// OrgTeam is a team (a group, in the API) of an organization.
type OrgTeam struct {
	ID          int64   `json:"id"`
	UUID        string  `json:"uuid"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	MemberCount int64   `json:"member_count"`
	Role        *string `json:"role"`
}

// TeamMember is a member of a team.
type TeamMember struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

// Repository is a repository as the list endpoint returns it.
type Repository struct {
	Name              string  `json:"name"`
	Namespace         string  `json:"namespace"`
	RepositoryType    *string `json:"repository_type"`
	StatusDescription string  `json:"status_description"`
	Description       *string `json:"description"`
	IsPrivate         bool    `json:"is_private"`
	StarCount         int64   `json:"star_count"`
	PullCount         int64   `json:"pull_count"`
	StorageSize       *int64  `json:"storage_size"`
	LastUpdated       Time    `json:"last_updated"`
	LastModified      Time    `json:"last_modified"`
	DateRegistered    Time    `json:"date_registered"`
}

// RepositoryDetail holds the fields only the single-repository endpoint returns.
type RepositoryDetail struct {
	FullDescription       *string                `json:"full_description"`
	ImmutableTagsSettings *ImmutableTagsSettings `json:"immutable_tags_settings"`
}

type ImmutableTagsSettings struct {
	Enabled bool     `json:"enabled"`
	Rules   []string `json:"rules"`
}

// RepositoryTeamPermission is the permission a team holds on a repository.
type RepositoryTeamPermission struct {
	GroupID    int64  `json:"group_id"`
	GroupName  string `json:"group_name"`
	Permission string `json:"permission"`
}

// AccessToken is a personal access token. The token value is deliberately not
// decoded: the API redacts it, and the provider never carries it.
type AccessToken struct {
	UUID        string   `json:"uuid"`
	ClientID    string   `json:"client_id"`
	CreatorIP   string   `json:"creator_ip"`
	CreatorUA   string   `json:"creator_ua"`
	CreatedAt   Time     `json:"created_at"`
	LastUsed    Time     `json:"last_used"`
	GeneratedBy string   `json:"generated_by"`
	IsActive    bool     `json:"is_active"`
	TokenLabel  string   `json:"token_label"`
	Scopes      []string `json:"scopes"`
	ExpiresAt   Time     `json:"expires_at"`
}

// OrgAccessToken is an organization access token. The token value is
// deliberately not decoded.
type OrgAccessToken struct {
	ID          string                   `json:"id"`
	Label       string                   `json:"label"`
	Description *string                  `json:"description"`
	CreatedBy   string                   `json:"created_by"`
	IsActive    bool                     `json:"is_active"`
	CreatedAt   Time                     `json:"created_at"`
	ExpiresAt   Time                     `json:"expires_at"`
	LastUsedAt  Time                     `json:"last_used_at"`
	Resources   []OrgAccessTokenResource `json:"resources"`
}

type OrgAccessTokenResource struct {
	Type   string   `json:"type"`
	Path   string   `json:"path"`
	Scopes []string `json:"scopes"`
}

// OrgSettings holds the Image Access Management settings.
type OrgSettings struct {
	RestrictedImages struct {
		Enabled                 bool `json:"enabled"`
		AllowOfficialImages     bool `json:"allow_official_images"`
		AllowVerifiedPublishers bool `json:"allow_verified_publishers"`
	} `json:"restricted_images"`
}

// RegistryAccessManagement holds the Registry Access Management settings.
type RegistryAccessManagement struct {
	Enabled            bool `json:"enabled"`
	StandardRegistries []struct {
		ID      string `json:"id"`
		Allowed bool   `json:"allowed"`
	} `json:"standard_registries"`
	CustomRegistries []struct {
		Address      string `json:"address"`
		FriendlyName string `json:"friendly_name"`
		Allowed      bool   `json:"allowed"`
	} `json:"custom_registries"`
}

// DockerHubAllowed reports whether Docker Hub is an allowed registry. Docker
// Hub is allowed unless the settings list it as disallowed.
func (r *RegistryAccessManagement) DockerHubAllowed() bool {
	for _, s := range r.StandardRegistries {
		if s.ID == "DockerHub" {
			return s.Allowed
		}
	}
	return true
}

// NamespaceSettings holds an organization's namespace settings.
type NamespaceSettings struct {
	DisablePublicRepositories   bool `json:"disable_public_repositories"`
	DisablePushMemberNamespaces bool `json:"disable_push_member_namespaces"`
	RepositoryAllowlistEnabled  bool `json:"repository_allowlist_enabled"`
}

// RegistrySettings holds an organization's registry settings.
type RegistrySettings struct {
	DefaultRepoVisibility string `json:"default_repo_visibility"`
}

// AuditLog is one audit log event.
type AuditLog struct {
	Account           string         `json:"account"`
	Action            string         `json:"action"`
	Name              string         `json:"name"`
	Actor             string         `json:"actor"`
	Data              map[string]any `json:"data"`
	Timestamp         Time           `json:"timestamp"`
	ActionDescription string         `json:"action_description"`
}

func esc(s string) string {
	return url.PathEscape(s)
}

func (c *DockercloudConnection) GetOrg(ctx context.Context, org string) (*Org, error) {
	var out Org
	if err := c.Get(ctx, "/v2/orgs/"+esc(org)+"/", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *DockercloudConnection) ListOrgMembers(ctx context.Context, org string) ([]OrgMember, error) {
	return GetPaged[OrgMember](ctx, c, "/v2/orgs/"+esc(org)+"/members", nil)
}

func (c *DockercloudConnection) ListOrgInvites(ctx context.Context, org string) ([]OrgInvite, error) {
	var out struct {
		Data []OrgInvite `json:"data"`
	}
	if err := c.Get(ctx, "/v2/orgs/"+esc(org)+"/invites", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func (c *DockercloudConnection) ListOrgTeams(ctx context.Context, org string) ([]OrgTeam, error) {
	return GetPaged[OrgTeam](ctx, c, "/v2/orgs/"+esc(org)+"/groups", nil)
}

func (c *DockercloudConnection) ListTeamMembers(ctx context.Context, org, team string) ([]TeamMember, error) {
	return GetPaged[TeamMember](ctx, c, "/v2/orgs/"+esc(org)+"/groups/"+esc(team)+"/members", nil)
}

func (c *DockercloudConnection) ListRepositories(ctx context.Context, namespace string) ([]Repository, error) {
	return GetPaged[Repository](ctx, c, "/v2/namespaces/"+esc(namespace)+"/repositories", nil)
}

func (c *DockercloudConnection) GetRepository(ctx context.Context, namespace, name string) (*RepositoryDetail, error) {
	var out RepositoryDetail
	if err := c.Get(ctx, "/v2/namespaces/"+esc(namespace)+"/repositories/"+esc(name), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetRepositoryTeamPermission returns the permission a team holds on a
// repository, or nil when it holds none.
func (c *DockercloudConnection) GetRepositoryTeamPermission(ctx context.Context, namespace, name string, teamID int64) (*RepositoryTeamPermission, error) {
	var out RepositoryTeamPermission
	path := "/v2/repositories/" + esc(namespace) + "/" + esc(name) + "/groups/" + strconv.FormatInt(teamID, 10) + "/"
	if err := c.Get(ctx, path, nil, &out); err != nil {
		if IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if out.Permission == "" {
		return nil, nil
	}
	return &out, nil
}

func (c *DockercloudConnection) ListAccessTokens(ctx context.Context) ([]AccessToken, error) {
	return GetPaged[AccessToken](ctx, c, "/v2/access-tokens", nil)
}

func (c *DockercloudConnection) ListOrgAccessTokens(ctx context.Context, org string) ([]OrgAccessToken, error) {
	return GetPaged[OrgAccessToken](ctx, c, "/v2/orgs/"+esc(org)+"/access-tokens", nil)
}

func (c *DockercloudConnection) GetOrgAccessToken(ctx context.Context, org, id string) (*OrgAccessToken, error) {
	var out OrgAccessToken
	if err := c.Get(ctx, "/v2/orgs/"+esc(org)+"/access-tokens/"+esc(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *DockercloudConnection) GetOrgSettings(ctx context.Context, org string) (*OrgSettings, error) {
	var out OrgSettings
	if err := c.Get(ctx, "/v2/orgs/"+esc(org)+"/settings", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *DockercloudConnection) GetRegistryAccessManagement(ctx context.Context, org string) (*RegistryAccessManagement, error) {
	var out RegistryAccessManagement
	if err := c.Get(ctx, "/v2/orgs/"+esc(org)+"/settings/registry-access-management", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *DockercloudConnection) GetNamespaceSettings(ctx context.Context, org string) (*NamespaceSettings, error) {
	var out NamespaceSettings
	if err := c.Get(ctx, "/v2/namespaces/"+esc(org)+"/settings", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *DockercloudConnection) GetRegistrySettings(ctx context.Context, org string) (*RegistrySettings, error) {
	var out RegistrySettings
	if err := c.Get(ctx, "/v2/namespaces/"+esc(org)+"/registry-settings", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Audit log bounds: the window the scan reads and the most events it keeps.
const (
	AuditLogWindow    = 30 * 24 * time.Hour
	auditLogPageSize  = 100
	auditLogMaxEvents = 1000
)

// ListAuditLogs reads the audit log events between from and to. The endpoint
// reports no total and no next link, so the walk ends on a short page or once
// auditLogMaxEvents are read; the latter logs a warning, since the window may
// hold more events.
func (c *DockercloudConnection) ListAuditLogs(ctx context.Context, account string, from, to time.Time) ([]AuditLog, error) {
	var logs []AuditLog
	more := false
	for page := 1; ; page++ {
		if len(logs) >= auditLogMaxEvents {
			more = true
			break
		}
		q := url.Values{}
		q.Set("from", from.UTC().Format(time.RFC3339))
		q.Set("to", to.UTC().Format(time.RFC3339))
		q.Set("page", strconv.Itoa(page))
		q.Set("page_size", strconv.Itoa(auditLogPageSize))
		var out struct {
			Logs []AuditLog `json:"logs"`
		}
		if err := c.Get(ctx, "/v2/auditlogs/"+esc(account), q, &out); err != nil {
			// A page past the end may answer 404.
			if page > 1 && IsNotFound(err) {
				break
			}
			return nil, err
		}
		logs = append(logs, out.Logs...)
		if len(out.Logs) < auditLogPageSize {
			break
		}
	}
	if more || len(logs) > auditLogMaxEvents {
		log.Warn().Str("account", account).Int("events", auditLogMaxEvents).
			Msg("dockercloud> audit log holds more events than the scan reads, only the newest are returned")
	}
	if len(logs) > auditLogMaxEvents {
		logs = logs[:auditLogMaxEvents]
	}
	return logs, nil
}
