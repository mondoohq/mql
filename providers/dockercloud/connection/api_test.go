// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtureServer serves each path with a fixed JSON body, behind the token
// exchange. A path missing from routes answers 404.
func fixtureServer(t *testing.T, routes map[string]string) *httptest.Server {
	var authCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer jwt", r.Header.Get("Authorization"))
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"not found","errinfo":null}`)
			return
		}
		fmt.Fprint(w, body)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestTimeDecode(t *testing.T) {
	var v struct {
		A Time `json:"a"`
		B Time `json:"b"`
		C Time `json:"c"`
		D Time `json:"d"`
		E Time `json:"e"`
	}
	// Synthetic: the documented timestamp formats (fractional and whole
	// seconds), null, empty, and a malformed value.
	require.NoError(t, json.Unmarshal([]byte(`{"a":"2021-01-05T21:06:53.506400Z","b":"2021-02-19T01:34:35Z","c":null,"d":"","e":"yesterday"}`), &v))
	require.NotNil(t, v.A.T)
	assert.Equal(t, time.Date(2021, 1, 5, 21, 6, 53, 506400000, time.UTC), v.A.T.UTC())
	require.NotNil(t, v.B.T)
	assert.Equal(t, 35, v.B.T.Second())
	assert.Nil(t, v.C.T)
	assert.Nil(t, v.D.T)
	assert.Nil(t, v.E.T, "a malformed date is null, not year 1")

	var absent struct {
		X Time `json:"x"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{}`), &absent))
	assert.Nil(t, absent.X.T)
}

func TestListOrgMembers(t *testing.T) {
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/orgs/operation/getV2OrgsByOrgNameMembers
	srv := fixtureServer(t, map[string]string{
		"/v2/orgs/docker/members": `{"count":2,"next":null,"previous":null,"results":[
			{"id":"0ab70deb065a43fcacd55d48caa945d8","company":"Docker Inc","date_joined":"2021-01-05T21:06:53.506400Z",
			 "full_name":"Jon Snow","gravatar_email":"","gravatar_url":"","location":"San Francisco","profile_url":"",
			 "type":"User","username":"dockeruser","email":"example@docker.com","role":"Owner","groups":["owners","dev"],
			 "is_guest":false,"primary_email":"example@docker.com","last_logged_in_at":"2024-06-01T10:00:00Z",
			 "last_seen_at":null,"last_desktop_version":"4.30.0"},
			{"id":"1bc","username":"guest","type":"User","role":"Member","groups":[],"is_guest":true,
			 "date_joined":"2022-03-01T00:00:00Z"}]}`,
	})
	members, err := newTestConn(srv).ListOrgMembers(context.Background(), "docker")
	require.NoError(t, err)
	require.Len(t, members, 2)

	m := members[0]
	assert.Equal(t, "0ab70deb065a43fcacd55d48caa945d8", m.ID)
	assert.Equal(t, "dockeruser", m.Username)
	assert.Equal(t, "Jon Snow", m.FullName)
	assert.Equal(t, "example@docker.com", m.Email)
	assert.Equal(t, "User", m.Type)
	assert.Equal(t, "Owner", m.Role)
	assert.Equal(t, []string{"owners", "dev"}, m.Groups)
	assert.False(t, m.IsGuest)
	require.NotNil(t, m.LastLoggedInAt.T)
	assert.Equal(t, 2024, m.LastLoggedInAt.T.Year())
	assert.Nil(t, m.LastSeenAt.T)

	g := members[1]
	assert.True(t, g.IsGuest)
	assert.Nil(t, g.LastLoggedInAt.T, "absent without Insights")
}

func TestListOrgInvites(t *testing.T) {
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/invites/operation/getV2OrgsByOrgNameInvites
	srv := fixtureServer(t, map[string]string{
		"/v2/orgs/docker/invites": `{"data":[{"id":"e36eca69-4cc8-4f17-9845-ae8c2b832691","inviter_username":"moby",
			"invitee":"invitee@docker.com","org":"docker","team":"owners","created_at":"2021-10-28T18:30:19.520861Z"}]}`,
	})
	invites, err := newTestConn(srv).ListOrgInvites(context.Background(), "docker")
	require.NoError(t, err)
	require.Len(t, invites, 1)
	assert.Equal(t, "e36eca69-4cc8-4f17-9845-ae8c2b832691", invites[0].ID)
	assert.Equal(t, "moby", invites[0].InviterUsername)
	assert.Equal(t, "invitee@docker.com", invites[0].Invitee)
	assert.Equal(t, "owners", invites[0].Team)
	assert.Equal(t, "", invites[0].Role, "role is not in the documented response")
	require.NotNil(t, invites[0].CreatedAt.T)
}

func TestListTeamMembers(t *testing.T) {
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/groups/operation/getV2OrgsByOrgNameGroupsByGroupNameMembers
	srv := fixtureServer(t, map[string]string{
		"/v2/orgs/docker/groups/dev/members": `{"count":1,"next":null,"previous":null,"results":[
			{"id":"0ab70deb","company":"","date_joined":"2021-01-05T21:06:53.506400Z","full_name":"Jon Snow",
			 "type":"User","username":"dockeruser","email":"example@docker.com"}]}`,
	})
	tm, err := newTestConn(srv).ListTeamMembers(context.Background(), "docker", "dev")
	require.NoError(t, err)
	require.Len(t, tm, 1)
	assert.Equal(t, "dockeruser", tm[0].Username)
}

func TestListRepositories(t *testing.T) {
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/repositories/operation/listNamespaceRepositories
	srv := fixtureServer(t, map[string]string{
		"/v2/namespaces/docker/repositories": `{"count":2,"next":null,"previous":null,"results":[
			{"name":"example-repo","namespace":"docker","repository_type":"image","status":1,"status_description":"active",
			 "description":"Example repository","is_private":false,"star_count":10,"pull_count":1000,
			 "last_updated":"2023-06-20T10:30:00Z","last_modified":"2023-06-20T10:30:00Z","date_registered":"2022-01-15T08:00:00Z",
			 "affiliation":"owner","media_types":["application/vnd.docker.container.image.v1+json"],
			 "content_types":["image"],"categories":[{"name":"Languages & frameworks","slug":"languages-and-frameworks"}],
			 "storage_size":123456789},
			{"name":"internal","namespace":"docker","repository_type":null,"status":1,"status_description":"active",
			 "description":null,"is_private":true,"star_count":0,"pull_count":0,
			 "last_updated":null,"last_modified":null,"date_registered":"2022-01-15T08:00:00Z"}]}`,
	})
	repos, err := newTestConn(srv).ListRepositories(context.Background(), "docker")
	require.NoError(t, err)
	require.Len(t, repos, 2)

	r := repos[0]
	assert.Equal(t, "example-repo", r.Name)
	assert.Equal(t, "docker", r.Namespace)
	require.NotNil(t, r.RepositoryType)
	assert.Equal(t, "image", *r.RepositoryType)
	assert.Equal(t, "active", r.StatusDescription)
	require.NotNil(t, r.Description)
	assert.Equal(t, "Example repository", *r.Description)
	assert.False(t, r.IsPrivate)
	assert.Equal(t, int64(10), r.StarCount)
	assert.Equal(t, int64(1000), r.PullCount)
	require.NotNil(t, r.StorageSize)
	assert.Equal(t, int64(123456789), *r.StorageSize)
	require.NotNil(t, r.LastUpdated.T)
	assert.Equal(t, 2023, r.LastUpdated.T.Year())

	p := repos[1]
	assert.True(t, p.IsPrivate)
	assert.Nil(t, p.Description)
	assert.Nil(t, p.RepositoryType)
	assert.Nil(t, p.StorageSize)
	assert.Nil(t, p.LastUpdated.T, "never pushed")
}

func TestGetRepository(t *testing.T) {
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/repositories/operation/GetRepository
	srv := fixtureServer(t, map[string]string{
		"/v2/namespaces/docker/repositories/example-repo": `{"user":"docker","name":"example-repo","namespace":"docker",
			"repository_type":"image","status":1,"status_description":"Active","description":"Example","is_private":false,
			"is_automated":false,"star_count":10,"pull_count":1000,"last_updated":"2023-06-20T10:30:00Z",
			"date_registered":"2022-01-15T08:00:00Z","collaborator_count":0,"has_starred":false,
			"full_description":"# Example\nLong text","permissions":{"read":true,"write":true,"admin":true},
			"immutable_tags_settings":{"enabled":true,"rules":["v.*","latest"]},"storage_size":1000}`,
		"/v2/namespaces/docker/repositories/plain": `{"name":"plain","namespace":"docker","full_description":null}`,
	})
	c := newTestConn(srv)
	d, err := c.GetRepository(context.Background(), "docker", "example-repo")
	require.NoError(t, err)
	require.NotNil(t, d.FullDescription)
	assert.Equal(t, "# Example\nLong text", *d.FullDescription)
	require.NotNil(t, d.ImmutableTagsSettings)
	assert.True(t, d.ImmutableTagsSettings.Enabled)
	assert.Equal(t, []string{"v.*", "latest"}, d.ImmutableTagsSettings.Rules)

	// Synthetic: no target showed this; settings and description absent.
	d, err = c.GetRepository(context.Background(), "docker", "plain")
	require.NoError(t, err)
	assert.Nil(t, d.FullDescription)
	assert.Nil(t, d.ImmutableTagsSettings)
}

func TestGetRepositoryTeamPermission(t *testing.T) {
	// Synthetic: from the RepositoryGroup schema in
	// https://docs.docker.com/reference/api/hub/latest/#tag/repositories/operation/CreateRepositoryGroup
	// read through the per-team route of the docker/terraform-provider-docker
	// client (internal/hubclient), which the published reference does not list.
	srv := fixtureServer(t, map[string]string{
		"/v2/repositories/docker/example-repo/groups/12345/": `{"group_name":"developers","permission":"write","group_id":12345}`,
	})
	c := newTestConn(srv)
	p, err := c.GetRepositoryTeamPermission(context.Background(), "docker", "example-repo", 12345)
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Equal(t, "write", p.Permission)
	assert.Equal(t, "developers", p.GroupName)

	// A team without access answers 404, which is "no permission", not an error.
	p, err = c.GetRepositoryTeamPermission(context.Background(), "docker", "example-repo", 99)
	require.NoError(t, err)
	assert.Nil(t, p)
}

func TestListAccessTokens(t *testing.T) {
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/access-tokens/operation/getV2AccessTokens
	srv := fixtureServer(t, map[string]string{
		"/v2/access-tokens": `{"count":2,"next":null,"previous":null,"active_count":1,"results":[
			{"uuid":"b30bbf97-506c-4ecd-aabc-842f3cb484fb","client_id":"HUB","creator_ip":"127.0.0.1",
			 "creator_ua":"some user agent","created_at":"2021-07-20T12:00:00.000000Z","last_used":null,
			 "generated_by":"manual","is_active":true,"token":"***","token_label":"ci",
			 "scopes":["repo:read"],"expires_at":"2027-01-01T00:00:00Z"},
			{"uuid":"c41","client_id":"HUB","created_at":"2020-01-01T00:00:00Z","last_used":"2024-05-01T08:00:00Z",
			 "generated_by":"manual","is_active":false,"token":"***","token_label":"old","scopes":["repo:admin"],
			 "expires_at":null}]}`,
	})
	tokens, err := newTestConn(srv).ListAccessTokens(context.Background())
	require.NoError(t, err)
	require.Len(t, tokens, 2)

	a := tokens[0]
	assert.Equal(t, "b30bbf97-506c-4ecd-aabc-842f3cb484fb", a.UUID)
	assert.Equal(t, "ci", a.TokenLabel)
	assert.Equal(t, []string{"repo:read"}, a.Scopes)
	assert.True(t, a.IsActive)
	assert.Equal(t, "HUB", a.ClientID)
	assert.Equal(t, "127.0.0.1", a.CreatorIP)
	assert.Equal(t, "some user agent", a.CreatorUA)
	assert.Equal(t, "manual", a.GeneratedBy)
	assert.Nil(t, a.LastUsed.T)
	require.NotNil(t, a.ExpiresAt.T)

	b := tokens[1]
	assert.False(t, b.IsActive)
	assert.Nil(t, b.ExpiresAt.T, "a token that never expires")
	require.NotNil(t, b.LastUsed.T)
}

func TestOrgAccessTokens(t *testing.T) {
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/org-access-tokens/operation/getV2OrgsByNameAccessTokens
	// and https://docs.docker.com/reference/api/hub/latest/#tag/org-access-tokens/operation/getV2OrgsByOrgNameAccessTokensByAccessTokenId
	srv := fixtureServer(t, map[string]string{
		"/v2/orgs/docker/access-tokens": `{"total":1,"next":null,"previous":null,"results":[
			{"id":"a7a5ef25-8889-43a0-8cc7-f2a94268e861","label":"My organization token","created_by":"moby",
			 "is_active":true,"created_at":"2022-05-20T12:00:00Z","expires_at":"2023-05-20T12:00:00Z","last_used_at":null}]}`,
		"/v2/orgs/docker/access-tokens/a7a5ef25-8889-43a0-8cc7-f2a94268e861": `{"id":"a7a5ef25-8889-43a0-8cc7-f2a94268e861",
			"label":"My organization token","created_by":"moby","is_active":true,"created_at":"2022-05-20T12:00:00Z",
			"expires_at":"2023-05-20T12:00:00Z","last_used_at":"2022-06-01T12:00:00Z",
			"resources":[{"type":"TYPE_REPO","path":"myorg/myrepo","scopes":["scope-image-pull"]},
			             {"type":"TYPE_ORG","path":"myorg/*","scopes":["scope-image-pull","scope-image-push"]}]}`,
	})
	c := newTestConn(srv)
	list, err := c.ListOrgAccessTokens(context.Background(), "docker")
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "My organization token", list[0].Label)
	assert.Equal(t, "moby", list[0].CreatedBy)
	assert.True(t, list[0].IsActive)
	assert.Nil(t, list[0].LastUsedAt.T)
	require.NotNil(t, list[0].ExpiresAt.T)
	assert.Empty(t, list[0].Resources, "the list does not carry resources")

	tok, err := c.GetOrgAccessToken(context.Background(), "docker", list[0].ID)
	require.NoError(t, err)
	require.Len(t, tok.Resources, 2)
	assert.Equal(t, "TYPE_REPO", tok.Resources[0].Type)
	assert.Equal(t, "myorg/myrepo", tok.Resources[0].Path)
	assert.Equal(t, []string{"scope-image-pull", "scope-image-push"}, tok.Resources[1].Scopes)
}

func TestOrgSettings(t *testing.T) {
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/org-settings/operation/getV2OrgsByNameSettings
	srv := fixtureServer(t, map[string]string{
		"/v2/orgs/docker/settings": `{"restricted_images":{"enabled":true,"allow_official_images":true,"allow_verified_publishers":false}}`,
	})
	s, err := newTestConn(srv).GetOrgSettings(context.Background(), "docker")
	require.NoError(t, err)
	assert.True(t, s.RestrictedImages.Enabled)
	assert.True(t, s.RestrictedImages.AllowOfficialImages)
	assert.False(t, s.RestrictedImages.AllowVerifiedPublishers)
}

func TestUndocumentedOrgSettings(t *testing.T) {
	// Synthetic: from the docker/terraform-provider-docker client
	// (internal/hubclient/client_organization.go); these routes are not in
	// the published API reference.
	srv := fixtureServer(t, map[string]string{
		"/v2/orgs/docker/": `{"id":"8f2c","orgname":"docker","full_name":"Docker, Inc.","location":"Palo Alto",
			"company":"Docker","date_joined":"2014-06-10T18:29:54.581455Z"}`,
		"/v2/orgs/docker/settings/registry-access-management": `{"enabled":true,
			"standard_registries":[{"id":"DockerHub","allowed":false}],
			"custom_registries":[{"address":"ghcr.io","friendly_name":"GitHub","allowed":true}]}`,
		"/v2/namespaces/docker/settings":          `{"disable_public_repositories":true,"disable_push_member_namespaces":false,"repository_allowlist_enabled":true}`,
		"/v2/namespaces/docker/registry-settings": `{"default_repo_visibility":"private"}`,
	})
	c := newTestConn(srv)
	ctx := context.Background()

	org, err := c.GetOrg(ctx, "docker")
	require.NoError(t, err)
	assert.Equal(t, "docker", org.Orgname)
	assert.Equal(t, "Docker, Inc.", org.FullName)
	assert.Equal(t, "Palo Alto", org.Location)
	assert.Equal(t, "Docker", org.Company)
	require.NotNil(t, org.DateJoined.T)
	assert.Equal(t, 2014, org.DateJoined.T.Year())

	ram, err := c.GetRegistryAccessManagement(ctx, "docker")
	require.NoError(t, err)
	assert.True(t, ram.Enabled)
	assert.False(t, ram.DockerHubAllowed())
	require.Len(t, ram.CustomRegistries, 1)
	assert.Equal(t, "ghcr.io", ram.CustomRegistries[0].Address)
	assert.Equal(t, "GitHub", ram.CustomRegistries[0].FriendlyName)
	assert.True(t, ram.CustomRegistries[0].Allowed)

	ns, err := c.GetNamespaceSettings(ctx, "docker")
	require.NoError(t, err)
	assert.True(t, ns.DisablePublicRepositories)
	assert.False(t, ns.DisablePushMemberNamespaces)
	assert.True(t, ns.RepositoryAllowlistEnabled)

	reg, err := c.GetRegistrySettings(ctx, "docker")
	require.NoError(t, err)
	assert.Equal(t, "private", reg.DefaultRepoVisibility)
}

func TestDockerHubAllowed(t *testing.T) {
	// Synthetic: Docker Hub is allowed unless the settings list it as disallowed.
	var none RegistryAccessManagement
	assert.True(t, none.DockerHubAllowed())

	var r RegistryAccessManagement
	require.NoError(t, json.Unmarshal([]byte(`{"standard_registries":[{"id":"DockerHub","allowed":true}]}`), &r))
	assert.True(t, r.DockerHubAllowed())
	require.NoError(t, json.Unmarshal([]byte(`{"standard_registries":[{"id":"DockerHub","allowed":false}]}`), &r))
	assert.False(t, r.DockerHubAllowed())
}

func TestListAuditLogs(t *testing.T) {
	// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/audit-logs/operation/AuditLogs_ListAuditLogs
	event := `{"account":"docker","action":"repo.tag.push","name":"docker/example","actor":"docker",
		"data":{"digest":"sha256:c1ae9c435032a276f80220c7d9b40f76266bbe79243d34f9cda30b76fe114dfa","tag":"latest"},
		"timestamp":"2021-02-19T01:34:35Z","action_description":"pushed the tag latest"}`

	t.Run("short page ends the walk", func(t *testing.T) {
		var authCalls, pages int32
		mux := http.NewServeMux()
		mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
		mux.HandleFunc("/v2/auditlogs/docker", func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&pages, 1)
			q := r.URL.Query()
			assert.Equal(t, "2021-02-01T00:00:00Z", q.Get("from"))
			assert.Equal(t, "2021-03-01T00:00:00Z", q.Get("to"))
			assert.Equal(t, "1", q.Get("page"))
			fmt.Fprintf(w, `{"logs":[%s]}`, event)
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		logs, err := newTestConn(srv).ListAuditLogs(context.Background(), "docker",
			time.Date(2021, 2, 1, 0, 0, 0, 0, time.UTC), time.Date(2021, 3, 1, 0, 0, 0, 0, time.UTC))
		require.NoError(t, err)
		assert.Equal(t, int32(1), pages)
		require.Len(t, logs, 1)
		assert.Equal(t, "repo.tag.push", logs[0].Action)
		assert.Equal(t, "docker/example", logs[0].Name)
		assert.Equal(t, "docker", logs[0].Actor)
		assert.Equal(t, "latest", logs[0].Data["tag"])
		assert.Equal(t, "pushed the tag latest", logs[0].ActionDescription)
		require.NotNil(t, logs[0].Timestamp.T)
	})

	t.Run("bounded by the event cap", func(t *testing.T) {
		// Synthetic: no target showed this; every page is full.
		var authCalls, pages int32
		mux := http.NewServeMux()
		mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
		mux.HandleFunc("/v2/auditlogs/docker", func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&pages, 1)
			n, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
			buf := `{"logs":[`
			for i := 0; i < n; i++ {
				if i > 0 {
					buf += ","
				}
				buf += event
			}
			fmt.Fprint(w, buf+`]}`)
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		out := captureLog(t)
		logs, err := newTestConn(srv).ListAuditLogs(context.Background(), "docker", time.Now().Add(-time.Hour), time.Now())
		require.NoError(t, err)
		assert.Len(t, logs, auditLogMaxEvents)
		assert.Equal(t, int32(auditLogMaxEvents/auditLogPageSize), pages)
		assert.Contains(t, out.String(), "only the newest are returned")
	})

	t.Run("404 past the end", func(t *testing.T) {
		// Synthetic: no target showed this; a page past the end answers 404.
		var authCalls int32
		mux := http.NewServeMux()
		mux.HandleFunc("/v2/auth/token", authHandler(t, "jwt", &authCalls))
		mux.HandleFunc("/v2/auditlogs/docker", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("page") != "1" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			buf := `{"logs":[`
			for i := 0; i < auditLogPageSize; i++ {
				if i > 0 {
					buf += ","
				}
				buf += event
			}
			fmt.Fprint(w, buf+`]}`)
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		out := captureLog(t)
		logs, err := newTestConn(srv).ListAuditLogs(context.Background(), "docker", time.Now().Add(-time.Hour), time.Now())
		require.NoError(t, err)
		assert.Len(t, logs, auditLogPageSize)
		assert.Empty(t, out.String(), "a log that fits is not reported as cut")
	})
}
