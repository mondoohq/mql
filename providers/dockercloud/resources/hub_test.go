// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/dockercloud/connection"
)

// newFakeRuntime connects a runtime to a local server that answers each path
// in routes with its body, behind the token exchange. A path missing from
// routes answers 404; a body of "403" answers 403.
func newFakeRuntime(t *testing.T, org string, routes map[string]string) *plugin.Runtime {
	t.Helper()
	runtime, _ := newCountingRuntime(t, org, routes)
	return runtime
}

// hitCounter counts the requests per path.
type hitCounter struct {
	mu   sync.Mutex
	hits map[string]int32
}

func (h *hitCounter) count(path string) int32 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hits[path]
}

// newCountingRuntime is newFakeRuntime that also counts the requests per path.
func newCountingRuntime(t *testing.T, org string, routes map[string]string) (*plugin.Runtime, *hitCounter) {
	t.Helper()
	hits := &hitCounter{hits: map[string]int32{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.mu.Lock()
		hits.hits[r.URL.Path]++
		hits.mu.Unlock()
		if r.URL.Path == "/v2/auth/token" {
			fmt.Fprint(w, `{"access_token":"jwt"}`)
			return
		}
		body, ok := routes[r.URL.Path]
		switch {
		case !ok:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"not found","errinfo":null}`)
		case body == "403":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"message":"permission denied","errinfo":null}`)
		default:
			fmt.Fprint(w, body)
		}
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Type:        "dockercloud",
		Options:     map[string]string{},
		Credentials: []*vault.Credential{testCredential()},
	}
	if org != "" {
		conf.Options[connection.OptionOrganization] = org
	}
	conn, err := connection.NewDockercloudConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	require.NoError(t, err)
	conn.SetBaseURL(srv.URL)
	conn.SetSandboxesBaseURL(srv.URL)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil), hits
}

func root(t *testing.T, runtime *plugin.Runtime) *mqlDockercloudHub {
	res, err := CreateResource(runtime, "dockercloud.hub", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlDockercloudHub)
}

// organization resolves dockercloud.hub.organization the way a query does.
func organization(t *testing.T, runtime *plugin.Runtime) *mqlDockercloudHubOrganization {
	res, err := NewResource(runtime, "dockercloud.hub.organization", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlDockercloudHubOrganization)
}

// orgRoutes are the organization endpoints.
// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/orgs/operation/getV2OrgsByOrgNameMembers,
// https://docs.docker.com/reference/api/hub/latest/#tag/groups/operation/getV2OrgsByOrgNameGroups,
// https://docs.docker.com/reference/api/hub/latest/#tag/invites/operation/getV2OrgsByOrgNameInvites and
// https://docs.docker.com/reference/api/hub/latest/#tag/org-access-tokens/operation/getV2OrgsByNameAccessTokens
var orgRoutes = map[string]string{
	"/v2/orgs/docker/members": `{"count":2,"next":null,"results":[
		{"id":"1","username":"moby","type":"User","role":"Owner","groups":["owners","dev"],"is_guest":false,"date_joined":"2021-01-05T21:06:53.506400Z"},
		{"id":"2","username":"whale","type":"User","role":"Member","groups":["dev","ghost-team"],"is_guest":true,"date_joined":"2022-01-05T21:06:53Z"}]}`,
	"/v2/orgs/docker/groups": `{"count":2,"next":null,"results":[
		{"id":10,"uuid":"u10","name":"owners","description":"","member_count":1,"role":"owner"},
		{"id":11,"uuid":"u11","name":"dev","description":"Developers","member_count":2,"role":null}]}`,
	"/v2/orgs/docker/groups/dev/members": `{"count":3,"next":null,"results":[
		{"id":"1","username":"moby"},{"id":"2","username":"WHALE"},{"id":"9","username":"departed"}]}`,
	"/v2/orgs/docker/invites": `{"data":[
		{"id":"i1","inviter_username":"moby","invitee":"new@docker.com","org":"docker","team":"dev","created_at":"2021-10-28T18:30:19.520861Z"},
		{"id":"i2","inviter_username":"departed","invitee":"other","org":"docker","team":"gone","created_at":"2021-10-28T18:30:19Z"}]}`,
	"/v2/orgs/docker/access-tokens": `{"total":2,"next":null,"results":[
		{"id":"t1","label":"ci","description":"CI pipeline","created_by":"moby","is_active":true,"created_at":"2022-05-20T12:00:00Z","expires_at":null,"last_used_at":null},
		{"id":"t2","label":"old","created_by":"departed","is_active":false,"created_at":"2022-05-20T12:00:00Z","expires_at":"2023-05-20T12:00:00Z","last_used_at":null}]}`,
	"/v2/orgs/docker/access-tokens/t1":                    `{"id":"t1","label":"ci","resources":[{"type":"TYPE_ORG","path":"docker/*","scopes":["scope-image-pull"]}]}`,
	"/v2/orgs/docker/access-tokens/t2":                    `{"id":"t2","label":"old","resources":[]}`,
	"/v2/namespaces/docker/registry-settings":             `{"default_repo_visibility":"private"}`,
	"/v2/orgs/docker/settings":                            `{"restricted_images":{"enabled":true,"allow_official_images":true,"allow_verified_publishers":false}}`,
	"/v2/orgs/docker/settings/registry-access-management": "403",
}

func TestOrganizationWithoutOrganization(t *testing.T) {
	runtime := newFakeRuntime(t, "", map[string]string{})
	_, err := NewResource(runtime, "dockercloud.hub.organization", map[string]*llx.RawData{})
	require.Error(t, err, "an account scan has no organization")
	assert.Contains(t, err.Error(), "--organization")
}

func TestOrgMembersAndTeams(t *testing.T) {
	runtime := newFakeRuntime(t, "docker", orgRoutes)
	org := organization(t, runtime)
	assert.Equal(t, "docker", org.Name.Data)

	members := org.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 2)
	whale := members.Data[1].(*mqlDockercloudHubOrganizationMember)
	assert.Equal(t, "Member", whale.Role.Data)
	assert.True(t, whale.IsGuest.Data)

	// A group name with no matching team is dropped, not invented.
	teams := whale.GetTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 1)
	assert.Equal(t, "dev", teams.Data[0].(*mqlDockercloudHubOrganizationTeam).Name.Data)

	orgTeams := org.GetTeams()
	require.NoError(t, orgTeams.Error)
	require.Len(t, orgTeams.Data, 2)
	dev := orgTeams.Data[1].(*mqlDockercloudHubOrganizationTeam)
	assert.Equal(t, "", dev.Role.Data, "a null role reads empty")
	// The team list and the member's team reference are the same resource.
	assert.Same(t, dev, teams.Data[0])

	// Team members resolve to organization members, matched case-insensitively;
	// a user no longer in the organization is dropped.
	tm := dev.GetMembers()
	require.NoError(t, tm.Error)
	require.Len(t, tm.Data, 2)
	assert.Same(t, whale, tm.Data[1])
}

func TestOrgInvitesAndTokens(t *testing.T) {
	runtime := newFakeRuntime(t, "docker", orgRoutes)
	org := organization(t, runtime)

	invites := org.GetInvites()
	require.NoError(t, invites.Error)
	require.Len(t, invites.Data, 2)

	first := invites.Data[0].(*mqlDockercloudHubOrganizationInvite)
	inviter := first.GetInviter()
	require.NoError(t, inviter.Error)
	require.NotNil(t, inviter.Data)
	assert.Equal(t, "moby", inviter.Data.Username.Data)
	team := first.GetTeam()
	require.NoError(t, team.Error)
	require.NotNil(t, team.Data)
	assert.Equal(t, "dev", team.Data.Name.Data)

	second := invites.Data[1].(*mqlDockercloudHubOrganizationInvite)
	assert.Equal(t, "departed", second.InviterUsername.Data)
	assert.True(t, second.GetInviter().IsNull(), "an inviter who left is null")
	assert.True(t, second.GetTeam().IsNull())

	tokens := org.GetAccessTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2)
	t1 := tokens.Data[0].(*mqlDockercloudHubOrganizationAccessToken)
	assert.True(t, t1.ExpiresAt.IsNull(), "a token that never expires")
	creator := t1.GetCreatedBy()
	require.NoError(t, creator.Error)
	assert.Equal(t, "moby", creator.Data.Username.Data)
	res := t1.GetResources()
	require.NoError(t, res.Error)
	require.Len(t, res.Data, 1)
	assert.Equal(t, "docker/*", res.Data[0].(map[string]any)["path"])

	desc := t1.GetDescription()
	require.NoError(t, desc.Error)
	assert.Equal(t, "CI pipeline", desc.Data)

	t2 := tokens.Data[1].(*mqlDockercloudHubOrganizationAccessToken)
	assert.True(t, t2.GetCreatedBy().IsNull())
	assert.Equal(t, "departed", t2.CreatedByUsername.Data)
	assert.False(t, t2.Active.Data)
	// Synthetic: a token without description in the list or the detail answer; no target showed this.
	noDesc := t2.GetDescription()
	require.NoError(t, noDesc.Error)
	assert.True(t, noDesc.IsNull(), "no description is null")
	assert.False(t, t2.ExpiresAt.IsNull())
}

func TestOrgSettingsFields(t *testing.T) {
	runtime := newFakeRuntime(t, "docker", orgRoutes)
	org := organization(t, runtime)

	enabled := org.GetImageAccessManagementEnabled()
	require.NoError(t, enabled.Error)
	assert.True(t, enabled.Data)
	verified := org.GetImageAccessManagementVerifiedPublishersAllowed()
	require.NoError(t, verified.Error)
	assert.False(t, verified.Data)

	vis := org.GetDefaultRepositoryVisibility()
	require.NoError(t, vis.Error)
	assert.Equal(t, "private", vis.Data)

	// A refused read is a classified error, never a false that reads as
	// "Registry Access Management is off".
	ram := org.GetRegistryAccessManagementEnabled()
	require.Error(t, ram.Error)
	assert.True(t, errors.Is(ram.Error, llx.ErrForbidden))

	// A refused list is an error, not an empty list.
	logs := org.GetAuditLog()
	require.Error(t, logs.Error)
}

// testCredential is a fake username and access token, used only against a
// local test server.
func testCredential() *vault.Credential {
	return &vault.Credential{
		Type:   vault.CredentialType_password,
		User:   testUser,
		Secret: []byte(strings.Repeat("x", 8)),
	}
}

const testUser = "moby"

func TestAuditLogs(t *testing.T) {
	// Synthetic: events shaped after the AuditLog schema of
	// https://docs.docker.com/reference/api/hub/latest/#tag/audit-logs; two
	// identical events in the same second; no target showed this.
	push := `{"account":"docker","action":"repo.tag.push","name":"docker/app","actor":"moby","data":{"digest":"sha256:1","tag":"v1"},"timestamp":"2024-03-01T10:00:00Z","action_description":"pushed v1"}`
	routes := map[string]string{}
	for k, v := range orgRoutes {
		routes[k] = v
	}
	routes["/v2/auditlogs/docker"] = `{"logs":[` + push + `,` + push + `,
		{"account":"docker","action":"team.member.add","name":"dev","actor":"moby","data":{"member":"whale"},"timestamp":"2024-02-28T09:00:00Z","action_description":"added whale"},
		{"account":"docker","action":"repo.create","name":"docker/x","actor":"departed","data":null,"timestamp":"2024-02-27T09:00:00Z","action_description":"created"}]}`
	org := organization(t, newFakeRuntime(t, "docker", routes))
	logs := org.GetAuditLog()
	require.NoError(t, logs.Error)
	require.Len(t, logs.Data, 4, "identical events are both kept")
	ids := map[string]bool{}
	for _, l := range logs.Data {
		ids[l.(*mqlDockercloudHubOrganizationAuditLogEntry).__id] = true
	}
	assert.Len(t, ids, 4)
	// Synthetic: an actor who left the organization, and an event without data.
	gone := logs.Data[3].(*mqlDockercloudHubOrganizationAuditLogEntry)
	assert.True(t, gone.GetActor().IsNull(), "an actor who is not a member is null")
	assert.Equal(t, map[string]any{}, gone.Data.Data)
	older := logs.Data[2].(*mqlDockercloudHubOrganizationAuditLogEntry)
	assert.Equal(t, "team.member.add", older.Action.Data)
	assert.Equal(t, "whale", older.Data.Data.(map[string]any)["member"])
	assert.False(t, older.CreatedAt.IsNull())
	assert.Equal(t, "moby", older.ActorName.Data)
	actor := older.GetActor()
	require.NoError(t, actor.Error)
	require.NotNil(t, actor.Data)
	assert.Equal(t, "1", actor.Data.Id.Data)

	// Synthetic: a newer event arrives; the older events keep their ids.
	routes["/v2/auditlogs/docker"] = `{"logs":[
		{"account":"docker","action":"repo.create","name":"docker/new","actor":"moby","data":{},"timestamp":"2024-03-02T10:00:00Z","action_description":"created"},
		{"account":"docker","action":"team.member.add","name":"dev","actor":"moby","data":{"member":"whale"},"timestamp":"2024-02-28T09:00:00Z","action_description":"added whale"}]}`
	org = organization(t, newFakeRuntime(t, "docker", routes))
	logs = org.GetAuditLog()
	require.NoError(t, logs.Error)
	require.Len(t, logs.Data, 2)
	assert.Equal(t, older.__id, logs.Data[1].(*mqlDockercloudHubOrganizationAuditLogEntry).__id)
}

func TestAuditLogKey(t *testing.T) {
	// Synthetic: events that differ in one field only; no target showed this.
	base := connection.AuditLog{Action: "repo.tag.push", Name: "docker/app", Actor: "moby", Data: map[string]any{"tag": "v1", "digest": "sha256:1"}}
	same := connection.AuditLog{Action: "repo.tag.push", Name: "docker/app", Actor: "moby", Data: map[string]any{"digest": "sha256:1", "tag": "v1"}}
	assert.Equal(t, auditLogKey(base), auditLogKey(same), "map order does not change the key")
	other := base
	other.Data = map[string]any{"tag": "v2", "digest": "sha256:1"}
	assert.NotEqual(t, auditLogKey(base), auditLogKey(other))
	other = base
	other.Actor = "whale"
	assert.NotEqual(t, auditLogKey(base), auditLogKey(other))
}
