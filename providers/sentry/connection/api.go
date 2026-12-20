// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
)

// The records below decode only the fields the resources read. Secret values
// the API can return (a client key's secret and DSN URLs, a project's
// security token, an app's client secret and webhook headers, an auth
// token's last characters) have no field here, so they are dropped while
// decoding and never reach a resource.

// FlexString decodes a JSON string or number, since the API sends some ids
// as numbers. null decodes to the empty string, so FlexString("") means
// either null or "": both mean "no id" for every field that uses it.
type FlexString string

func (f *FlexString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		*f = ""
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = FlexString(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*f = FlexString(n.String())
	return nil
}

// Organization is the detailed organization record from
// GET /organizations/{org}/. Settings the server leaves out stay nil.
type Organization struct {
	ID          FlexString `json:"id"`
	Slug        string     `json:"slug"`
	Name        string     `json:"name"`
	DateCreated *time.Time `json:"dateCreated"`
	Status      struct {
		ID string `json:"id"`
	} `json:"status"`
	Links struct {
		RegionURL string `json:"regionUrl"`
	} `json:"links"`

	Require2FA                 *bool    `json:"require2FA"`
	RequireEmailVerification   *bool    `json:"requireEmailVerification"`
	HasAuthProvider            *bool    `json:"hasAuthProvider"`
	RequiresSso                *bool    `json:"requiresSso"`
	OpenMembership             *bool    `json:"openMembership"`
	AllowJoinRequests          *bool    `json:"allowJoinRequests"`
	AllowMemberInvite          *bool    `json:"allowMemberInvite"`
	AllowMemberProjectCreation *bool    `json:"allowMemberProjectCreation"`
	AllowSuperuserAccess       *bool    `json:"allowSuperuserAccess"`
	DefaultRole                string   `json:"defaultRole"`
	AllowSharedIssues          *bool    `json:"allowSharedIssues"`
	EnhancedPrivacy            *bool    `json:"enhancedPrivacy"`
	EventsMemberAdmin          *bool    `json:"eventsMemberAdmin"`
	AlertsMemberWrite          *bool    `json:"alertsMemberWrite"`
	AttachmentsRole            string   `json:"attachmentsRole"`
	DebugFilesRole             string   `json:"debugFilesRole"`
	DataScrubber               *bool    `json:"dataScrubber"`
	DataScrubberDefaults       *bool    `json:"dataScrubberDefaults"`
	ScrubIPAddresses           *bool    `json:"scrubIPAddresses"`
	SensitiveFields            []string `json:"sensitiveFields"`
	SafeFields                 []string `json:"safeFields"`
	ScrapeJavaScript           *bool    `json:"scrapeJavaScript"`
	StoreCrashReports          *int64   `json:"storeCrashReports"`
}

// AuthProvider is the SSO auth provider from
// GET /organizations/{org}/auth-provider/.
type AuthProvider struct {
	ID                FlexString `json:"id"`
	ProviderName      string     `json:"provider_name"`
	PendingLinksCount *int64     `json:"pending_links_count"`
	DefaultRole       string     `json:"default_role"`
	RequireLink       *bool      `json:"require_link"`
	ScimEnabled       *bool      `json:"scim_enabled"`
}

// Member is an organization member or pending invite from
// GET /organizations/{org}/members/ and GET /teams/{org}/{team}/members/.
type Member struct {
	ID           FlexString      `json:"id"`
	Email        string          `json:"email"`
	Name         string          `json:"name"`
	OrgRole      string          `json:"orgRole"`
	LegacyRole   string          `json:"role"`
	Pending      *bool           `json:"pending"`
	Expired      *bool           `json:"expired"`
	InviteStatus string          `json:"inviteStatus"`
	DateCreated  *time.Time      `json:"dateCreated"`
	Flags        map[string]bool `json:"flags"`
	User         *struct {
		ID              FlexString `json:"id"`
		IsActive        *bool      `json:"isActive"`
		HasPasswordAuth *bool      `json:"hasPasswordAuth"`
		Has2fa          *bool      `json:"has2fa"`
		LastLogin       *time.Time `json:"lastLogin"`
	} `json:"user"`
	// Set on team member lists only.
	TeamRole *string `json:"teamRole"`
}

// Role is the organization role. Older servers send only `role`.
func (m Member) Role() string {
	if m.OrgRole != "" {
		return m.OrgRole
	}
	return m.LegacyRole
}

// Flag reads a membership flag, such as sso:linked. An absent flag is nil.
func (m Member) Flag(name string) *bool {
	v, ok := m.Flags[name]
	if !ok {
		return nil
	}
	return &v
}

// Team is a team from GET /organizations/{org}/teams/.
type Team struct {
	ID          FlexString      `json:"id"`
	Slug        string          `json:"slug"`
	Name        string          `json:"name"`
	DateCreated *time.Time      `json:"dateCreated"`
	MemberCount *int64          `json:"memberCount"`
	Flags       map[string]bool `json:"flags"`
}

// TeamRef is the short team record a project carries.
type TeamRef struct {
	ID   FlexString `json:"id"`
	Slug string     `json:"slug"`
	Name string     `json:"name"`
}

// Project is a project from GET /organizations/{org}/projects/.
type Project struct {
	ID          FlexString `json:"id"`
	Slug        string     `json:"slug"`
	Name        string     `json:"name"`
	Platform    *string    `json:"platform"`
	DateCreated *time.Time `json:"dateCreated"`
	Teams       []TeamRef  `json:"teams"`
}

// ProjectDetails holds the settings of GET /projects/{org}/{project}/ that
// the project list does not carry. The security token is not decoded.
type ProjectDetails struct {
	Status               string         `json:"status"`
	DataScrubber         *bool          `json:"dataScrubber"`
	DataScrubberDefaults *bool          `json:"dataScrubberDefaults"`
	ScrubIPAddresses     *bool          `json:"scrubIPAddresses"`
	SensitiveFields      []string       `json:"sensitiveFields"`
	SafeFields           []string       `json:"safeFields"`
	AllowedDomains       []string       `json:"allowedDomains"`
	ScrapeJavaScript     *bool          `json:"scrapeJavaScript"`
	SecurityTokenHeader  *string        `json:"securityTokenHeader"`
	VerifySSL            *bool          `json:"verifySSL"`
	StoreCrashReports    *int64         `json:"storeCrashReports"`
	ResolveAge           *int64         `json:"resolveAge"`
	Options              map[string]any `json:"options"`
}

// FilterList reads a newline-separated filter option, such as
// filters:blacklisted_ips. An unset option reads as an empty list.
func (p ProjectDetails) FilterList(option string) []string {
	s, _ := p.Options[option].(string)
	out := []string{}
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// SpikeProtection reports whether spike protection is on. The project stores
// the opposite, quotas:spike-protection-disabled; nil when it is absent.
func (p ProjectDetails) SpikeProtection() *bool {
	disabled, ok := p.Options["quotas:spike-protection-disabled"].(bool)
	if !ok {
		return nil
	}
	on := !disabled
	return &on
}

// InboundFilter is a built-in data filter from
// GET /projects/{org}/{project}/filters/. `active` is a boolean, or, for
// legacy-browsers, the list of browsers the filter drops.
type InboundFilter struct {
	ID     string          `json:"id"`
	Active json.RawMessage `json:"active"`
}

// State returns whether the filter is on and its subfilters. A filter whose
// active value is a list is on when the list is not empty.
func (f InboundFilter) State() (bool, []string) {
	var b bool
	if json.Unmarshal(f.Active, &b) == nil {
		return b, []string{}
	}
	var list []string
	if json.Unmarshal(f.Active, &list) == nil && list != nil {
		return len(list) > 0, list
	}
	return false, []string{}
}

// ClientKey is a client key from GET /projects/{org}/{project}/keys/. The
// secret, the public key and the DSN URLs are not decoded.
type ClientKey struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	IsActive    *bool      `json:"isActive"`
	DateCreated *time.Time `json:"dateCreated"`
	RateLimit   *struct {
		Window *int64 `json:"window"`
		Count  *int64 `json:"count"`
	} `json:"rateLimit"`
	BrowserSdkVersion       string `json:"browserSdkVersion"`
	DynamicSdkLoaderOptions *struct {
		HasReplay      *bool `json:"hasReplay"`
		HasPerformance *bool `json:"hasPerformance"`
		HasDebug       *bool `json:"hasDebug"`
	} `json:"dynamicSdkLoaderOptions"`
}

// Integration is an installed integration from
// GET /organizations/{org}/integrations/. Its configuration is not decoded.
type Integration struct {
	ID                            FlexString `json:"id"`
	Name                          string     `json:"name"`
	DomainName                    string     `json:"domainName"`
	AccountType                   *string    `json:"accountType"`
	Status                        string     `json:"status"`
	OrganizationIntegrationStatus string     `json:"organizationIntegrationStatus"`
	Scopes                        []string   `json:"scopes"`
	ExternalID                    FlexString `json:"externalId"`
	Provider                      struct {
		Key      string   `json:"key"`
		Name     string   `json:"name"`
		Features []string `json:"features"`
	} `json:"provider"`
}

// Repository is a connected repository from GET /organizations/{org}/repos/.
type Repository struct {
	ID          FlexString `json:"id"`
	Name        string     `json:"name"`
	URL         *string    `json:"url"`
	Status      *string    `json:"status"`
	DateCreated *time.Time `json:"dateCreated"`
	Provider    *struct {
		Name string `json:"name"`
	} `json:"provider"`
	IntegrationID FlexString `json:"integrationId"`
}

// SentryApp is an integration platform app from
// GET /organizations/{org}/sentry-apps/. The client id and secret and the
// webhook headers are not decoded.
type SentryApp struct {
	UUID           string   `json:"uuid"`
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	Status         string   `json:"status"`
	Author         *string  `json:"author"`
	Scopes         []string `json:"scopes"`
	Events         []string `json:"events"`
	WebhookURL     *string  `json:"webhookUrl"`
	RedirectURL    *string  `json:"redirectUrl"`
	AllowedOrigins []string `json:"allowedOrigins"`
	IsAlertable    *bool    `json:"isAlertable"`
	VerifyInstall  *bool    `json:"verifyInstall"`
}

// URLHost returns the host of a URL, or the empty string when the URL is
// unset or has no host. Only the host is reported: a webhook URL can carry a
// secret in its path or query.
func URLHost(raw *string) string {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(*raw))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// URLScheme returns the lower-cased scheme of a URL, or the empty string when
// none is set, it does not parse, or it has no host.
func URLScheme(raw *string) string {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(*raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme)
}

// OrgAuthToken is an organization auth token from
// GET /organizations/{org}/org-auth-tokens/. The last characters of the
// token are not decoded.
type OrgAuthToken struct {
	ID                FlexString `json:"id"`
	Name              string     `json:"name"`
	Scopes            []string   `json:"scopes"`
	DateCreated       *time.Time `json:"dateCreated"`
	DateLastUsed      *time.Time `json:"dateLastUsed"`
	ProjectLastUsedID FlexString `json:"projectLastUsedId"`
}

type alertCondition struct {
	Type string `json:"type"`
}

// AlertAction is one action of an alert.
type AlertAction struct {
	Type          string     `json:"type"`
	IntegrationID FlexString `json:"integrationId"`
	Status        string     `json:"status"`
	Config        struct {
		TargetType       *string    `json:"targetType"`
		TargetIdentifier FlexString `json:"targetIdentifier"`
	} `json:"config"`
}

// Alert is an alert from GET /organizations/{org}/workflows/.
type Alert struct {
	ID          FlexString      `json:"id"`
	Name        string          `json:"name"`
	Type        string          `json:"type"`
	Enabled     *bool           `json:"enabled"`
	Environment json.RawMessage `json:"environment"`
	Owner       *string         `json:"owner"`
	Config      struct {
		Frequency *int64 `json:"frequency"`
	} `json:"config"`
	Triggers *struct {
		LogicType  string           `json:"logicType"`
		Conditions []alertCondition `json:"conditions"`
		Actions    []AlertAction    `json:"actions"`
	} `json:"triggers"`
	ActionFilters []struct {
		LogicType  string           `json:"logicType"`
		Conditions []alertCondition `json:"conditions"`
		Actions    []AlertAction    `json:"actions"`
	} `json:"actionFilters"`
	DateCreated   *time.Time   `json:"dateCreated"`
	DateUpdated   *time.Time   `json:"dateUpdated"`
	LastTriggered *time.Time   `json:"lastTriggered"`
	DetectorIDs   []FlexString `json:"detectorIds"`
}

// MonitorIDs returns the ids of the monitors (detectors) that feed the alert.
func (a Alert) MonitorIDs() []string {
	out := make([]string, 0, len(a.DetectorIDs))
	for _, id := range a.DetectorIDs {
		if id != "" {
			out = append(out, string(id))
		}
	}
	return out
}

// Detector is a monitor from GET /organizations/{org}/detectors/. Only the
// project it belongs to is decoded.
type Detector struct {
	ID        FlexString `json:"id"`
	ProjectID FlexString `json:"projectId"`
}

// EnvironmentName returns the environment the alert is limited to, or the
// empty string for every environment. The server sends a name or null.
func (a Alert) EnvironmentName() string {
	var s string
	if json.Unmarshal(a.Environment, &s) == nil {
		return s
	}
	var obj struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(a.Environment, &obj) == nil {
		return obj.Name
	}
	return ""
}

// TriggerConditions returns the types of the trigger conditions.
func (a Alert) TriggerConditions() []string {
	out := []string{}
	if a.Triggers != nil {
		for _, c := range a.Triggers.Conditions {
			out = append(out, c.Type)
		}
	}
	return out
}

// FilterConditions returns the types of the conditions of every action filter.
func (a Alert) FilterConditions() []string {
	out := []string{}
	for _, f := range a.ActionFilters {
		for _, c := range f.Conditions {
			out = append(out, c.Type)
		}
	}
	return out
}

// Actions returns the actions of the triggers and of every action filter.
func (a Alert) Actions() []AlertAction {
	out := []AlertAction{}
	if a.Triggers != nil {
		out = append(out, a.Triggers.Actions...)
	}
	for _, f := range a.ActionFilters {
		out = append(out, f.Actions...)
	}
	return out
}

// OwnerUserID returns the user id of an owner such as user:123456, or the
// empty string when a team or nobody owns the alert.
func (a Alert) OwnerUserID() string {
	return ownerID(a.Owner, "user:")
}

// OwnerTeamID returns the team id of an owner such as team:456789, or the
// empty string when a user or nobody owns the alert.
func (a Alert) OwnerTeamID() string {
	return ownerID(a.Owner, "team:")
}

// ownerID reads the numeric id of an owner with the given prefix.
func ownerID(owner *string, prefix string) string {
	if owner == nil {
		return ""
	}
	id, ok := strings.CutPrefix(*owner, prefix)
	if !ok {
		return ""
	}
	if _, err := strconv.ParseUint(id, 10, 64); err != nil {
		return ""
	}
	return id
}

// orgPath builds /organizations/{org}/{rest}. Sentry's API paths all end in
// a slash, so a fixed query goes after it, as in orgPath(org, "?detailed=0");
// do() splits the query off the path before it builds the request URL.
func orgPath(org, rest string) string {
	return "/organizations/" + url.PathEscape(org) + "/" + rest
}

func projectPath(org, project, rest string) string {
	return "/projects/" + url.PathEscape(org) + "/" + url.PathEscape(project) + "/" + rest
}

// Organization reads the organization's details and settings.
func (c *Client) Organization(ctx context.Context, org string) (*Organization, error) {
	var out Organization
	if _, err := c.GetJSON(ctx, orgPath(org, "?detailed=0"), "org:read", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AuthProvider reads the SSO auth provider, or nil when none is configured
// (the server answers 204 No Content).
func (c *Client) AuthProvider(ctx context.Context, org string) (*AuthProvider, error) {
	var out AuthProvider
	found, err := c.GetJSON(ctx, orgPath(org, "auth-provider/"), "org:read", &out)
	if err != nil || !found {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Members(ctx context.Context, org string) ([]Member, error) {
	return List[Member](ctx, c, orgPath(org, "members/"), "member:read")
}

func (c *Client) Teams(ctx context.Context, org string) ([]Team, error) {
	return List[Team](ctx, c, orgPath(org, "teams/?detailed=0"), "team:read")
}

func (c *Client) TeamMembers(ctx context.Context, org, team string) ([]Member, error) {
	return List[Member](ctx, c, "/teams/"+url.PathEscape(org)+"/"+url.PathEscape(team)+"/members/", "team:read")
}

func (c *Client) Projects(ctx context.Context, org string) ([]Project, error) {
	return List[Project](ctx, c, orgPath(org, "projects/"), "project:read")
}

func (c *Client) ProjectDetails(ctx context.Context, org, project string) (*ProjectDetails, error) {
	var out ProjectDetails
	if _, err := c.GetJSON(ctx, projectPath(org, project, ""), "project:read", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) InboundFilters(ctx context.Context, org, project string) ([]InboundFilter, error) {
	return List[InboundFilter](ctx, c, projectPath(org, project, "filters/"), "project:read")
}

func (c *Client) ClientKeys(ctx context.Context, org, project string) ([]ClientKey, error) {
	return List[ClientKey](ctx, c, projectPath(org, project, "keys/"), "project:read")
}

func (c *Client) Integrations(ctx context.Context, org string) ([]Integration, error) {
	return List[Integration](ctx, c, orgPath(org, "integrations/"), "org:read")
}

func (c *Client) Repositories(ctx context.Context, org string) ([]Repository, error) {
	return List[Repository](ctx, c, orgPath(org, "repos/"), "org:read")
}

func (c *Client) SentryApps(ctx context.Context, org string) ([]SentryApp, error) {
	return List[SentryApp](ctx, c, orgPath(org, "sentry-apps/"), "org:read")
}

// OrgAuthTokens lists the organization auth tokens. Sentry serves the list
// only to a signed-in session or to an OAuth application token with the
// org:tokens scope; it refuses every personal, organization and internal
// integration token, whatever scopes it holds. A refusal of a token whose
// prefix marks it as a personal (sntryu_) or organization (sntrys_) token is
// therefore not a missing permission but a token that cannot read the list.
func (c *Client) OrgAuthTokens(ctx context.Context, org string) ([]OrgAuthToken, error) {
	list, err := List[OrgAuthToken](ctx, c, orgPath(org, "org-auth-tokens/"), orgTokensScope)
	if err != nil && errors.Is(err, llx.ErrForbidden) && tokenCannotListOrgTokens(c.token) {
		return nil, llx.NotApplicable(fmt.Errorf("sentry serves organization auth tokens only to a signed-in session or an OAuth application token with the %s scope, not to a personal or organization auth token: %w", orgTokensScope, err))
	}
	return list, err
}

const orgTokensScope = "org:tokens"

// tokenCannotListOrgTokens reports whether the token is a personal or an
// organization auth token, which the org auth token list always refuses.
func tokenCannotListOrgTokens(token string) bool {
	return strings.HasPrefix(token, "sntryu_") || strings.HasPrefix(token, "sntrys_")
}

func (c *Client) Detectors(ctx context.Context, org string) ([]Detector, error) {
	return List[Detector](ctx, c, orgPath(org, "detectors/"), "alerts:read")
}

func (c *Client) Alerts(ctx context.Context, org string) ([]Alert, error) {
	return List[Alert](ctx, c, orgPath(org, "workflows/"), "alerts:read")
}
