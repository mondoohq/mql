// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestOrganization(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/organizations/update-an-organization/,
	// whose example response is the detailed organization record.
	c := fixtureServer(t, map[string]served{"/api/0/organizations/the-interstellar-jurisdiction/": {status: 200, file: "organization.json"}})
	org, err := c.Organization(context.Background(), "the-interstellar-jurisdiction")
	require.NoError(t, err)

	assert.Equal(t, FlexString("2"), org.ID)
	assert.Equal(t, "the-interstellar-jurisdiction", org.Slug)
	assert.Equal(t, "active", org.Status.ID)
	assert.Equal(t, "https://us.sentry.io", org.Links.RegionURL)
	assert.Equal(t, false, *org.Require2FA)
	assert.Equal(t, false, *org.RequiresSso)
	assert.Equal(t, false, *org.HasAuthProvider)
	assert.Equal(t, true, *org.OpenMembership)
	assert.Equal(t, true, *org.AllowSharedIssues)
	assert.Equal(t, false, *org.EnhancedPrivacy)
	assert.Equal(t, true, *org.AllowJoinRequests)
	assert.Equal(t, true, *org.EventsMemberAdmin)
	assert.Equal(t, true, *org.AlertsMemberWrite)
	assert.Equal(t, true, *org.ScrapeJavaScript)
	assert.Equal(t, false, *org.DataScrubber)
	assert.Equal(t, false, *org.DataScrubberDefaults)
	assert.Equal(t, int64(0), *org.StoreCrashReports)
	assert.Equal(t, "member", org.DefaultRole)
	assert.Equal(t, "member", org.AttachmentsRole)
	assert.Equal(t, "admin", org.DebugFilesRole)
	assert.Equal(t, []string{}, org.SensitiveFields)
	// The documented example does not carry requireEmailVerification, so it
	// stays unknown rather than reading as false.
	assert.Nil(t, org.RequireEmailVerification)
}

func TestAuthProvider(t *testing.T) {
	// Synthetic: from AuthProviderSerializer in
	// https://github.com/getsentry/sentry/blob/master/src/sentry/api/serializers/models/auth_provider.py;
	// the endpoint has no API reference page.
	c := fixtureServer(t, map[string]served{
		"/api/0/organizations/sso/auth-provider/": {status: 200, body: `{"id":"7","provider_name":"okta","pending_links_count":3,"login_url":"https://sentry.io/organizations/sso/issues/","default_role":"member","require_link":true,"scim_enabled":false}`},
		// Synthetic: from the same endpoint's source, which answers 204 when
		// no provider is configured.
		"/api/0/organizations/nosso/auth-provider/": {status: 204},
	})
	ap, err := c.AuthProvider(context.Background(), "sso")
	require.NoError(t, err)
	require.NotNil(t, ap)
	assert.Equal(t, "okta", ap.ProviderName)
	assert.Equal(t, int64(3), *ap.PendingLinksCount)
	assert.True(t, *ap.RequireLink)
	assert.False(t, *ap.ScimEnabled)
	assert.Equal(t, "member", ap.DefaultRole)

	ap, err = c.AuthProvider(context.Background(), "nosso")
	require.NoError(t, err)
	assert.Nil(t, ap)
}

func TestMembers(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/organizations/list-an-organizations-members/,
	// one accepted member and one pending invite.
	c := fixtureServer(t, map[string]served{"/api/0/organizations/acme/members/": {status: 200, file: "members.json"}})
	members, err := c.Members(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, members, 2)

	m := members[0]
	assert.Equal(t, FlexString("57377908164"), m.ID)
	assert.Equal(t, "member", m.Role())
	assert.False(t, *m.Pending)
	require.NotNil(t, m.User)
	assert.False(t, *m.User.Has2fa)
	assert.True(t, *m.User.IsActive)
	assert.Equal(t, FlexString("280094367316"), m.User.ID)
	assert.False(t, *m.Flag("sso:linked"))
	assert.Nil(t, m.Flag("no-such-flag"))
	assert.Nil(t, m.TeamRole)

	invite := members[1]
	assert.True(t, *invite.Pending)
	assert.Nil(t, invite.User)
}

func TestMemberRoleFallsBackToLegacyRole(t *testing.T) {
	// Synthetic: an older server that sends only `role`.
	var m Member
	require.NoError(t, json.Unmarshal([]byte(`{"id":1,"role":"admin"}`), &m))
	assert.Equal(t, "admin", m.Role())
	assert.Equal(t, FlexString("1"), m.ID)
}

func TestTeamsAndTeamMembers(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/teams/list-an-organizations-teams/
	// and https://docs.sentry.io/api/teams/list-a-teams-members/.
	c := fixtureServer(t, map[string]served{
		"/api/0/organizations/acme/teams/":                 {status: 200, file: "teams.json"},
		"/api/0/teams/acme/powerful-abolitionist/members/": {status: 200, file: "team-members.json"},
	})
	teams, err := c.Teams(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, teams, 2)
	assert.Equal(t, "ancient-gabelers", teams[0].Slug)
	assert.Equal(t, int64(2), *teams[0].MemberCount)
	assert.Equal(t, false, teams[1].Flags["idp:provisioned"])

	members, err := c.TeamMembers(context.Background(), "acme", "powerful-abolitionist")
	require.NoError(t, err)
	require.Len(t, members, 1)
	assert.Equal(t, "member", *members[0].TeamRole)
	assert.Equal(t, FlexString("57377908164"), members[0].ID)
}

func TestProjects(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/organizations/list-an-organizations-projects/.
	c := fixtureServer(t, map[string]served{"/api/0/organizations/acme/projects/": {status: 200, file: "projects.json"}})
	projects, err := c.Projects(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, projects, 1)
	assert.Equal(t, "prime-mover", projects[0].Slug)
	assert.Equal(t, "", *projects[0].Platform)
	assert.Equal(t, []TeamRef{{ID: "2", Slug: "powerful-abolitionist", Name: "Powerful Abolitionist"}}, projects[0].Teams)
}

func TestProjectDetails(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/projects/retrieve-a-project/,
	// with the security token replaced by secretSentinel.
	c := fixtureServer(t, map[string]served{"/api/0/projects/acme/pump-station/": {status: 200, file: "project.json"}})
	d, err := c.ProjectDetails(context.Background(), "acme", "pump-station")
	require.NoError(t, err)

	assert.Equal(t, "active", d.Status)
	assert.Equal(t, []string{"getsentry.com", "app.getsentry.com", "www.getsentry.com", "sentry.io"}, d.AllowedDomains)
	assert.Equal(t, []string{"sudo"}, d.SensitiveFields)
	assert.Equal(t, []string{}, d.SafeFields)
	assert.False(t, *d.DataScrubber)
	assert.True(t, *d.ScrapeJavaScript)
	assert.True(t, *d.VerifySSL)
	assert.Nil(t, d.SecurityTokenHeader)
	assert.Equal(t, int64(5), *d.StoreCrashReports)
	assert.Equal(t, int64(168), *d.ResolveAge)
	// The documented project leaves spike protection on.
	require.NotNil(t, d.SpikeProtection())
	assert.True(t, *d.SpikeProtection())
	// The documented filter options are empty strings.
	assert.Equal(t, []string{}, d.FilterList("filters:blacklisted_ips"))

	b, err := json.Marshal(d)
	require.NoError(t, err)
	assert.NotContains(t, string(b), secretSentinel)
}

func TestProjectFilterOptions(t *testing.T) {
	// Synthetic: filter options set, one entry per line as the project
	// settings form stores them, and spike protection turned off.
	d := ProjectDetails{Options: map[string]any{
		"filters:blacklisted_ips":          "10.0.0.0/8\n 192.168.1.1 \n\n",
		"filters:releases":                 "1.0.*",
		"quotas:spike-protection-disabled": true,
	}}
	assert.Equal(t, []string{"10.0.0.0/8", "192.168.1.1"}, d.FilterList("filters:blacklisted_ips"))
	assert.Equal(t, []string{"1.0.*"}, d.FilterList("filters:releases"))
	assert.Equal(t, []string{}, d.FilterList("filters:error_messages"))
	assert.False(t, *d.SpikeProtection())

	// Synthetic: a server that does not report spike protection.
	assert.Nil(t, ProjectDetails{}.SpikeProtection())
}

func TestInboundFilters(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/projects/list-a-projects-data-filters/.
	c := fixtureServer(t, map[string]served{"/api/0/projects/acme/web/filters/": {status: 200, file: "filters.json"}})
	filters, err := c.InboundFilters(context.Background(), "acme", "web")
	require.NoError(t, err)
	require.Len(t, filters, 5)

	got := map[string]bool{}
	for _, f := range filters {
		active, _ := f.State()
		got[f.ID] = active
	}
	assert.Equal(t, map[string]bool{
		"browser-extensions":   false,
		"filtered-transaction": true,
		"legacy-browsers":      true,
		"localhost":            false,
		"web-crawlers":         true,
	}, got)

	active, subfilters := filters[2].State()
	assert.True(t, active)
	assert.Equal(t, []string{"opera", "edge", "safari", "chrome", "ie", "opera_mini", "firefox", "android"}, subfilters)

	// Synthetic: legacy-browsers with no browser selected is off.
	active, subfilters = InboundFilter{ID: "legacy-browsers", Active: json.RawMessage(`[]`)}.State()
	assert.False(t, active)
	assert.Equal(t, []string{}, subfilters)
}

func TestClientKeysCarryNoSecret(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/projects/list-a-projects-client-keys/,
	// with the secret and the secret DSN replaced by secretSentinel.
	c := fixtureServer(t, map[string]served{"/api/0/projects/acme/web/keys/": {status: 200, file: "keys.json"}})
	keys, err := c.ClientKeys(context.Background(), "acme", "web")
	require.NoError(t, err)
	require.Len(t, keys, 2)

	k := keys[0]
	assert.Equal(t, "Liked Pegasus", k.Name)
	assert.True(t, *k.IsActive)
	require.NotNil(t, k.RateLimit)
	assert.Equal(t, int64(1000), *k.RateLimit.Count)
	assert.Equal(t, int64(7200), *k.RateLimit.Window)
	assert.Equal(t, "7.x", k.BrowserSdkVersion)
	assert.True(t, *k.DynamicSdkLoaderOptions.HasReplay)
	assert.Nil(t, keys[1].RateLimit)

	b, err := json.Marshal(keys)
	require.NoError(t, err)
	assert.NotContains(t, string(b), secretSentinel)
}

func TestIntegrations(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/integrations/list-an-organizations-available-integrations/.
	c := fixtureServer(t, map[string]served{"/api/0/organizations/acme/integrations/": {status: 200, file: "integrations.json"}})
	list, err := c.Integrations(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, list, 1)
	i := list[0]
	assert.Equal(t, FlexString("24817"), i.ID)
	assert.Equal(t, "slack", i.Provider.Key)
	assert.Equal(t, "Slack", i.Provider.Name)
	assert.Equal(t, "alphabet-soup.slack.com", i.DomainName)
	assert.Nil(t, i.AccountType)
	assert.Contains(t, i.Scopes, "chat:write")
	assert.Equal(t, []string{"alert-rule", "chat-unfurl"}, i.Provider.Features)
	assert.Equal(t, FlexString("7252394"), i.ExternalID)
}

func TestRepositories(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/organizations/list-an-organizations-repositories/,
	// whose example carries only id, name and dateCreated.
	c := fixtureServer(t, map[string]served{"/api/0/organizations/acme/repos/": {status: 200, file: "repos.json"}})
	list, err := c.Repositories(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "sentry/sentry", list[0].Name)
	assert.Nil(t, list[0].URL)
	assert.Nil(t, list[0].Provider)
	assert.Equal(t, FlexString(""), list[0].IntegrationID)

	// Synthetic: from RepositorySerializer in
	// https://github.com/getsentry/sentry/blob/master/src/sentry/api/serializers/models/repository.py,
	// a repository connected through the GitHub integration.
	var r Repository
	require.NoError(t, json.Unmarshal([]byte(`{"id":"4","name":"acme/web","url":"https://github.com/acme/web","provider":{"id":"integrations:github","name":"GitHub"},"status":"active","dateCreated":"2024-01-02T03:04:05Z","integrationId":"24817","externalSlug":"acme/web","externalId":"123"}`), &r))
	assert.Equal(t, "GitHub", r.Provider.Name)
	assert.Equal(t, FlexString("24817"), r.IntegrationID)
	assert.Equal(t, "active", *r.Status)
}

// sentryAppsBody is a list of two apps. Synthetic: from SentryAppSerializer
// in https://github.com/getsentry/sentry/blob/master/src/sentry/sentry_apps/api/serializers/sentry_app.py;
// the endpoint has no API reference page. The client secret and the webhook
// header value are secretSentinel.
const sentryAppsBody = `[
  {"allowedOrigins":["https://ci.example.com"],"author":"Acme","avatars":[],"events":["issue","error"],
   "webhookEvents":["issue.created","error.created"],"featureData":[],"isAlertable":true,"isDisabled":false,
   "metadata":{},"name":"Acme CI","overview":null,"popularity":1,"redirectUrl":null,"schema":{},
   "scopes":["project:read","event:read"],"slug":"acme-ci-1a2b3c","status":"internal",
   "uuid":"7f3b7b3e-1111-4222-8333-944455556666","verifyInstall":false,
   "webhookUrl":"https://hooks.example.com/sentry?key=` + secretSentinel + `",
   "webhookHeaders":[{"key":"X-Auth","value":"` + secretSentinel + `"}],
   "clientId":"abc","clientSecret":"` + secretSentinel + `","owner":{"id":1,"slug":"acme"}},
  {"allowedOrigins":[],"author":"Acme","events":[],"isAlertable":false,"name":"Acme Portal",
   "redirectUrl":"https://portal.example.com/sentry/callback","scopes":["org:read"],"slug":"acme-portal",
   "status":"unpublished","uuid":"8f3b7b3e-1111-4222-8333-944455556666","verifyInstall":true,"webhookUrl":null}
]`

func TestSentryApps(t *testing.T) {
	c := fixtureServer(t, map[string]served{"/api/0/organizations/acme/sentry-apps/": {status: 200, body: sentryAppsBody}})
	apps, err := c.SentryApps(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, apps, 2)

	assert.Equal(t, "internal", apps[0].Status)
	assert.Equal(t, []string{"project:read", "event:read"}, apps[0].Scopes)
	assert.Equal(t, "hooks.example.com", URLHost(apps[0].WebhookURL))
	assert.Equal(t, "", URLHost(apps[0].RedirectURL))
	assert.Equal(t, "", URLHost(apps[1].WebhookURL))
	assert.Equal(t, "portal.example.com", URLHost(apps[1].RedirectURL))
	assert.Equal(t, "https", URLScheme(apps[1].RedirectURL))
	assert.Equal(t, "", URLScheme(apps[1].WebhookURL))
	// Synthetic: a URL without a host has no scheme worth reporting.
	noHost := "mailto:ops@example.com"
	assert.Equal(t, "", URLScheme(&noHost))
	upper := "HTTP://hooks.example.com/x"
	assert.Equal(t, "http", URLScheme(&upper))
	assert.True(t, *apps[1].VerifyInstall)

	// The decoded records keep the webhook URL, which can carry a secret in
	// its query; the resource reports only its host. The client secret and
	// the webhook headers are never decoded.
	withoutURL := apps[0]
	withoutURL.WebhookURL = nil
	b, err := json.Marshal(withoutURL)
	require.NoError(t, err)
	assert.NotContains(t, string(b), secretSentinel)
}

func TestURLHost(t *testing.T) {
	s := func(v string) *string { return &v }
	assert.Equal(t, "hooks.example.com", URLHost(s("https://hooks.example.com:8443/x?token=y")))
	assert.Equal(t, "", URLHost(nil))
	assert.Equal(t, "", URLHost(s("  ")))
	assert.Equal(t, "", URLHost(s("not a url")))
	assert.Equal(t, "", URLHost(s("://bad")))
}

func TestOrgAuthTokens(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/organizations/list-an-organizations-org-auth-tokens/.
	c := fixtureServer(t, map[string]served{"/api/0/organizations/acme/org-auth-tokens/": {status: 200, file: "org-auth-tokens.json"}})
	tokens, err := c.OrgAuthTokens(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, tokens, 2)
	assert.Equal(t, "CI release uploads", tokens[0].Name)
	assert.Equal(t, []string{"org:ci"}, tokens[0].Scopes)
	require.NotNil(t, tokens[0].DateLastUsed)
	assert.Equal(t, FlexString("2"), tokens[0].ProjectLastUsedID)
	assert.Nil(t, tokens[1].DateLastUsed)
	assert.Equal(t, FlexString(""), tokens[1].ProjectLastUsedID)

	b, err := json.Marshal(tokens)
	require.NoError(t, err)
	// The last characters of the token are not decoded.
	assert.NotContains(t, string(b), "Jk4Q")
}

func TestOrgAuthTokensRefusal(t *testing.T) {
	// Synthetic: Sentry answers 403 to every token that is not an OAuth
	// application token with org:tokens; no target showed this.
	refuse := map[string]served{"/api/0/organizations/acme/org-auth-tokens/": {status: 403,
		body: `{"detail":"You do not have permission to perform this action."}`}}

	// A token without a known prefix may be an OAuth application token that
	// lacks the scope: forbidden, naming org:tokens.
	_, err := fixtureServer(t, refuse).OrgAuthTokens(context.Background(), "acme")
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, []string{"org:tokens"}, lerr.Permissions)

	// A personal or organization auth token can never read the list.
	for _, token := range []string{"sntryu_abc", "sntrys_abc"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		c := &Client{baseURL: srv.URL, token: token, http: http.DefaultClient}
		_, err := c.OrgAuthTokens(context.Background(), "acme")
		srv.Close()
		require.Error(t, err, token)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err), token)
	}
}

func TestAlerts(t *testing.T) {
	// Synthetic: from https://docs.sentry.io/api/monitors/fetch-alerts/.
	c := fixtureServer(t, map[string]served{"/api/0/organizations/acme/workflows/": {status: 200, file: "workflows.json"}})
	alerts, err := c.Alerts(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, alerts, 3)

	a := alerts[0]
	assert.Equal(t, "Send a notification for high priority issues", a.Name)
	assert.True(t, *a.Enabled)
	assert.Equal(t, int64(30), *a.Config.Frequency)
	assert.Equal(t, "", a.EnvironmentName())
	assert.Equal(t, []string{"new_high_priority_issue", "existing_high_priority_issue"}, a.TriggerConditions())
	assert.Equal(t, []string{}, a.FilterConditions())
	require.Len(t, a.Actions(), 1)
	assert.Equal(t, "email", a.Actions()[0].Type)
	assert.Equal(t, "issue_owners", *a.Actions()[0].Config.TargetType)
	assert.Nil(t, a.LastTriggered)
	assert.Equal(t, "", a.OwnerTeamID())

	assert.Equal(t, "456789", alerts[1].OwnerTeamID())
	assert.Equal(t, []string{"event_frequency_count"}, alerts[1].FilterConditions())
	assert.Equal(t, FlexString("1234567890"), alerts[1].Actions()[0].Config.TargetIdentifier)
	assert.Nil(t, alerts[2].Owner)
}

func TestAlertEnvironmentAndOwner(t *testing.T) {
	// Synthetic: an alert limited to an environment, sent as a name.
	a := Alert{Environment: json.RawMessage(`"production"`)}
	assert.Equal(t, "production", a.EnvironmentName())
	// Synthetic: an environment sent as an object.
	a = Alert{Environment: json.RawMessage(`{"id":"1","name":"staging"}`)}
	assert.Equal(t, "staging", a.EnvironmentName())

	owner := func(s string) Alert { return Alert{Owner: &s} }
	assert.Equal(t, "", owner("user:123456").OwnerTeamID())
	assert.Equal(t, "", owner("team:").OwnerTeamID())
	assert.Equal(t, "", owner("team:abc").OwnerTeamID())
	assert.Equal(t, "42", owner("team:42").OwnerTeamID())

	assert.Equal(t, "123456", owner("user:123456").OwnerUserID())
	assert.Equal(t, "", owner("team:42").OwnerUserID())
	assert.Equal(t, "", owner("user:abc").OwnerUserID())
	assert.Equal(t, "", Alert{}.OwnerUserID())
}

func TestAlertMonitorIDs(t *testing.T) {
	// Synthetic: detectorIds sent as numbers and as strings; no target showed this.
	var a Alert
	require.NoError(t, json.Unmarshal([]byte(`{"id":"1","detectorIds":[11,"12",null]}`), &a))
	assert.Equal(t, []string{"11", "12"}, a.MonitorIDs())
	assert.Equal(t, []string{}, Alert{}.MonitorIDs())
}

func TestDetectors(t *testing.T) {
	// Synthetic: shaped like https://docs.sentry.io/api/monitors/fetch-an-organizations-monitors/,
	// reduced to the id and projectId fields; no target showed this.
	c := fixtureServer(t, map[string]served{"/api/0/organizations/acme/detectors/": {status: 200,
		body: `[{"id":"11","projectId":"3","name":"Error monitor","type":"error"},{"id":12,"projectId":99,"type":"uptime_domain_failure"}]`}})
	list, err := c.Detectors(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, Detector{ID: "11", ProjectID: "3"}, list[0])
	assert.Equal(t, Detector{ID: "12", ProjectID: "99"}, list[1])
}

func TestFlexString(t *testing.T) {
	var v struct {
		A, B, C FlexString
	}
	require.NoError(t, json.Unmarshal([]byte(`{"A":"x","B":4505281256090153,"C":null}`), &v))
	assert.Equal(t, FlexString("x"), v.A)
	assert.Equal(t, FlexString("4505281256090153"), v.B)
	assert.Equal(t, FlexString(""), v.C)
	assert.Error(t, json.Unmarshal([]byte(`{"A":true}`), &v))
}
