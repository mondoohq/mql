// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/cloudfoundry/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// The GUIDs of the fixture foundation.
const (
	orgAcme    = "3d29c479-c055-4242-bea0-874f96216ba4"
	orgSandbox = "574749e9-5723-42fa-b7f6-c60242b3dfde"
	spaceProd  = "71800a1f-3119-49bb-b0aa-ff1588c6a33b"
	appWeb     = "f7a8eb38-0fc5-49df-99e3-5214679461d1"
	appAPI     = "565960a2-50c4-44d5-9994-5aa97446dd89"
)

// fixtureRuntime is a runtime whose connection talks to a local TLS server
// that answers with the recorded responses of a foundation.
//
// Measured: Korifi 0.18.0 on a local kind cluster, 2026-12-24, read as its
// administrator: the organizations acme (spaces prod and dev) and sandbox
// (space scratch), the docker app web in prod (two instances, one variable,
// bound to the user-provided service legacy-db), the app api in dev, which
// was never started, and a second login that is auditor of prod.
func fixtureRuntime(t *testing.T, requests *[]string) *plugin.Runtime {
	t.Helper()
	lists := map[string]string{
		"/v3/organizations":               "organizations.json",
		"/v3/spaces":                      "spaces.json",
		"/v3/apps":                        "apps.json",
		"/v3/processes":                   "processes.json",
		"/v3/routes":                      "routes.json",
		"/v3/domains":                     "domains.json",
		"/v3/service_instances":           "service_instances.json",
		"/v3/service_credential_bindings": "service_credential_bindings.json",
		"/v3/stacks":                      "stacks.json",
		"/v3/buildpacks":                  "buildpacks.json",
		"/v3/roles":                       "roles.json",
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests != nil {
			*requests = append(*requests, r.URL.Path)
		}
		if name, ok := lists[r.URL.Path]; ok {
			data, err := os.ReadFile("testdata/" + name)
			require.NoError(t, err)
			_, _ = w.Write(data)
			return
		}
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`{"links":{"cloud_controller_v3":{"href":"https://localhost:443/v3","meta":{"version":"3.117.0+cf-k8s"}},"login":{"href":"https://localhost:443","meta":{"version":""}},"uaa":null},"cf_on_k8s":true}`))
		case "/v3/info":
			_, _ = w.Write([]byte(`{"build":"v0.18.0","cli_version":{"minimum":"","recommended":""},"description":"Korifi Cloud Foundry Environment","name":"korifi","version":"v0.18.0","custom":{}}`))
		case "/v3/users":
			_, _ = w.Write([]byte(`{"pagination":{"total_results":0,"total_pages":1,"next":null,"previous":null},"resources":[]}`))
		case "/v3/apps/" + appWeb + "/droplets/current":
			data, err := os.ReadFile("testdata/droplet-current.json")
			require.NoError(t, err)
			_, _ = w.Write(data)
		case "/v3/apps/" + appAPI + "/droplets/current":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"detail":"Droplet not found","title":"CF-ResourceNotFound","code":10010}]}`))
		case "/v3/apps/" + appWeb + "/ssh_enabled":
			_, _ = w.Write([]byte(`{"enabled":false,"reason":"Disabled globally"}`))
		case "/v3/apps/" + appWeb + "/environment_variables":
			_, _ = w.Write([]byte(`{"var":{"LOG_LEVEL":"info"}}`))
		case "/v3/apps/" + appAPI + "/environment_variables":
			// What the auditor of another space got for an app's variables.
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":[{"detail":"You are not authorized to perform the requested action","title":"CF-NotAuthorized","code":10003}]}`))
		case "/v3/security_groups":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":[{"detail":"Experimental security groups support is not enabled","title":"CF-InvalidRequest","code":10004}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"detail":"Unknown request","title":"CF-NotFound","code":10000}]}`))
		}
	}))
	t.Cleanup(srv.Close)

	conn, err := connection.NewCloudfoundryConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{connection.OptionAPI: srv.URL},
		Insecure:    true,
		Credentials: []*vault.Credential{{Type: vault.CredentialType_bearer, Secret: []byte("tok")}},
	})
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

func names[T any](t *testing.T, items []any, name func(T) string) []string {
	t.Helper()
	out := make([]string, 0, len(items))
	for _, item := range items {
		typed, ok := item.(T)
		require.True(t, ok)
		out = append(out, name(typed))
	}
	return out
}

func TestFoundation(t *testing.T) {
	root, err := rootOf(fixtureRuntime(t, nil))
	require.NoError(t, err)
	assert.Equal(t, "korifi", root.GetName().Data)
	assert.Equal(t, "v0.18.0", root.GetBuild().Data)
	assert.Equal(t, "Korifi Cloud Foundry Environment", root.GetDescription().Data)
	assert.Equal(t, "3.117.0+cf-k8s", root.GetApiVersion().Data)
}

func TestOrganizationsAndSpaces(t *testing.T) {
	var requests []string
	root, err := rootOf(fixtureRuntime(t, &requests))
	require.NoError(t, err)

	orgs := root.GetOrganizations()
	require.NoError(t, orgs.Error)
	require.Len(t, orgs.Data, 2)
	acme := orgs.Data[0].(*mqlCloudfoundryOrganization)
	assert.Equal(t, orgAcme, acme.Id.Data)
	assert.Equal(t, "acme", acme.Name.Data)
	assert.False(t, acme.Suspended.Data)
	assert.Equal(t, time.Date(2026, 12, 24, 16, 35, 13, 0, time.UTC), acme.CreatedAt.Data.UTC())
	assert.Equal(t, "v0.18.0", acme.Annotations.Data["korifi.cloudfoundry.org/creation-version"])

	spaces := acme.GetSpaces()
	require.NoError(t, spaces.Error)
	assert.Equal(t, []string{"prod", "dev"}, names(t, spaces.Data, func(s *mqlCloudfoundrySpace) string { return s.Name.Data }))
	sandbox := orgs.Data[1].(*mqlCloudfoundryOrganization)
	assert.Equal(t, []string{"scratch"}, names(t, sandbox.GetSpaces().Data, func(s *mqlCloudfoundrySpace) string { return s.Name.Data }))

	prod := spaces.Data[0].(*mqlCloudfoundrySpace)
	org := prod.GetOrganization()
	require.NoError(t, org.Error)
	assert.Same(t, acme, org.Data)
	assert.Equal(t, []string{"web"}, names(t, prod.GetApps().Data, func(a *mqlCloudfoundryApp) string { return a.Name.Data }))
	assert.Equal(t, []string{"legacy-db"}, names(t, prod.GetServiceInstances().Data, func(s *mqlCloudfoundryServiceInstance) string { return s.Name.Data }))
	assert.Equal(t, []string{"web.apps-127-0-0-1.nip.io"}, names(t, prod.GetRoutes().Data, func(r *mqlCloudfoundryRoute) string { return r.Url.Data }))

	// The references resolve through the lists: each list is read once.
	count := map[string]int{}
	for _, path := range requests {
		count[path]++
	}
	assert.Equal(t, 1, count["/v3/spaces"])
	assert.Equal(t, 1, count["/v3/organizations"])
}

func TestDomains(t *testing.T) {
	root, err := rootOf(fixtureRuntime(t, nil))
	require.NoError(t, err)
	domains := root.GetDomains()
	require.NoError(t, domains.Error)
	require.Len(t, domains.Data, 1)
	d := domains.Data[0].(*mqlCloudfoundryDomain)
	assert.Equal(t, "apps-127-0-0-1.nip.io", d.Name.Data)
	assert.False(t, d.Internal.Data)
	assert.Equal(t, []any{"http"}, d.SupportedProtocols.Data)
	// A domain shared with all organizations has no owner.
	org := d.GetOrganization()
	require.NoError(t, org.Error)
	assert.Nil(t, org.Data)
	assert.True(t, org.State&plugin.StateIsNull != 0)
}

func TestBuildpacksAndStacks(t *testing.T) {
	root, err := rootOf(fixtureRuntime(t, nil))
	require.NoError(t, err)

	// Korifi gives buildpacks and stacks an empty GUID. Five buildpacks with
	// one cache key would all read as the first.
	buildpacks := root.GetBuildpacks()
	require.NoError(t, buildpacks.Error)
	assert.Equal(t,
		[]string{"paketo-buildpacks/java", "paketo-buildpacks/go", "paketo-buildpacks/nodejs", "paketo-buildpacks/ruby", "paketo-buildpacks/procfile"},
		names(t, buildpacks.Data, func(b *mqlCloudfoundryBuildpack) string { return b.Name.Data }))
	java := buildpacks.Data[0].(*mqlCloudfoundryBuildpack)
	assert.True(t, java.Id.State&plugin.StateIsNull != 0)
	assert.Equal(t, "io.buildpacks.stacks.jammy", java.StackName.Data)
	// The buildpack's stack is the entry of the foundation's stack list.
	stacks := root.GetStacks()
	require.NoError(t, stacks.Error)
	require.Len(t, stacks.Data, 1)
	assert.Same(t, stacks.Data[0], java.GetStack().Data)

	// Measured: Korifi 0.18.0, 2026-12-26. Apps that name buildpacks get them
	// in the order of the names, a name that is a URL selects nothing, an app
	// without a stack matches by name, and a stack the foundation does not
	// have selects nothing. The names asked for here differ from the apps on
	// that foundation; the buildpacks are the ones recorded from it.
	all, err := resourcesOf[*mqlCloudfoundryBuildpack](buildpacks)
	require.NoError(t, err)
	goBp, ruby := buildpacks.Data[1], buildpacks.Data[3]
	asked := []any{"paketo-buildpacks/ruby", "https://github.com/example/buildpack", "paketo-buildpacks/go"}
	assert.Equal(t, []any{ruby, goBp}, buildpacksNamed(asked, "io.buildpacks.stacks.jammy", all))
	assert.Equal(t, []any{ruby, goBp}, buildpacksNamed(asked, "", all))
	assert.Empty(t, buildpacksNamed(asked, "cflinuxfs4", all))
	assert.Empty(t, buildpacksNamed(nil, "", all))
	assert.Equal(t, "paketo-buildpacks/java@25.0.0", java.Filename.Data)
	assert.Equal(t, int64(1), java.Position.Data)
	assert.True(t, java.Enabled.Data)
	assert.False(t, java.Locked.Data)

	stacks = root.GetStacks()
	require.NoError(t, stacks.Error)
	require.Len(t, stacks.Data, 1)
	assert.Equal(t, "io.buildpacks.stacks.jammy", stacks.Data[0].(*mqlCloudfoundryStack).Name.Data)
}

func TestBuildpackKey(t *testing.T) {
	// Synthetic: a foundation with GUIDs, and one name on two stacks.
	stack3, stack4 := "cflinuxfs3", "cflinuxfs4"
	assert.Equal(t, "g1", (&buildpackRecord{GUID: "g1", Name: "java_buildpack", Stack: &stack4}).key())
	assert.NotEqual(t,
		(&buildpackRecord{Name: "java_buildpack", Stack: &stack3}).key(),
		(&buildpackRecord{Name: "java_buildpack", Stack: &stack4}).key())
	assert.Equal(t, "java_buildpack@", (&buildpackRecord{Name: "java_buildpack"}).key())
}

func TestRolesAndUsers(t *testing.T) {
	root, err := rootOf(fixtureRuntime(t, nil))
	require.NoError(t, err)
	roles := root.GetRoles()
	require.NoError(t, roles.Error)
	require.Len(t, roles.Data, 10)

	var auditor *mqlCloudfoundryRole
	for _, item := range roles.Data {
		if role := item.(*mqlCloudfoundryRole); role.Type.Data == "space_auditor" {
			auditor = role
		}
	}
	require.NotNil(t, auditor)
	space := auditor.GetSpace()
	require.NoError(t, space.Error)
	assert.Equal(t, spaceProd, space.Data.Id.Data)
	// A role in a space names no organization.
	org := auditor.GetOrganization()
	require.NoError(t, org.Error)
	assert.Nil(t, org.Data)

	// Korifi's user list is empty, so the holder is known by its GUID alone.
	users := root.GetUsers()
	require.NoError(t, users.Error)
	assert.Empty(t, users.Data)
	user := auditor.GetUser()
	require.NoError(t, user.Error)
	assert.Equal(t, "system:serviceaccount:cf:mql-auditor", user.Data.Id.Data)
	assert.True(t, user.Data.Name.State&plugin.StateIsNull != 0)
	held := user.Data.GetRoles()
	require.NoError(t, held.Error)
	assert.ElementsMatch(t, []string{"organization_user", "space_auditor"}, names(t, held.Data, func(r *mqlCloudfoundryRole) string { return r.Type.Data }))

	prodRoles, err := filterAny(roles, func(r *mqlCloudfoundryRole) bool { return r.spaceGUID == spaceProd })
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"space_manager", "space_developer", "space_auditor"}, names(t, prodRoles, func(r *mqlCloudfoundryRole) string { return r.Type.Data }))
}

func TestUserRecord(t *testing.T) {
	// Measured: /v3/users of Cloud Foundry (API 3.240.0), 2026-12-24: a user
	// of UAA, and a UAA client that holds a role, which has no user name.
	var recs []userRecord
	require.NoError(t, json.Unmarshal([]byte(`[
	  {"guid":"edb33c47-28c3-4238-8e0b-81455cfbe3f2","created_at":"2026-12-24T17:24:18Z","updated_at":"2026-12-24T17:24:18Z","username":"alice","presentation_name":"alice","origin":"uaa"},
	  {"guid":"mql-auditor","created_at":"2026-12-24T17:24:23Z","updated_at":"2026-12-24T17:24:23Z","username":null,"presentation_name":"mql-auditor","origin":null}]`), &recs))
	require.Len(t, recs, 2)
	assert.Equal(t, "edb33c47-28c3-4238-8e0b-81455cfbe3f2", recs[0].GUID)
	assert.Equal(t, llx.StringData("alice"), stringOrNil(recs[0].Username))
	assert.Equal(t, llx.StringData("uaa"), stringOrNil(recs[0].Origin))
	assert.Equal(t, llx.NilData, stringOrNil(recs[1].Username))
	assert.Equal(t, llx.NilData, stringOrNil(recs[1].Origin))
	assert.Equal(t, llx.StringData("mql-auditor"), stringOrNil(recs[1].PresentationName))
}

func TestPartsAFoundationDoesNotOffer(t *testing.T) {
	root, err := rootOf(fixtureRuntime(t, nil))
	require.NoError(t, err)
	// Measured: Korifi has no feature flags and, by default, no security groups.
	assert.ErrorIs(t, root.GetFeatureFlags().Error, llx.ErrNotApplicable)
	assert.ErrorIs(t, root.GetSecurityGroups().Error, llx.ErrNotApplicable)
	// The rest of the foundation still reads.
	assert.NoError(t, root.GetStacks().Error)
}

// Measured: /v3/security_groups of Cloud Foundry (API 3.240.0), 2026-12-24,
// for a group made with one rule of each shape and bound to one space for
// running apps. The API leaves out the parts a rule does not state.
func TestSecurityGroupRecord(t *testing.T) {
	var rec securityGroupRecord
	require.NoError(t, json.Unmarshal([]byte(`{
	  "guid": "8775cc36-f826-466c-ae3e-709dd277ed9d",
	  "created_at": "2026-12-24T17:24:18Z",
	  "updated_at": "2026-12-24T17:24:18Z",
	  "name": "internal-https",
	  "rules": [
	    {"description": "internal https", "destination": "10.0.0.0/8", "ports": "443,8443", "protocol": "tcp"},
	    {"code": 0, "destination": "0.0.0.0/0", "protocol": "icmp", "type": 8},
	    {"destination": "192.168.0.0/16", "log": true, "protocol": "all"}
	  ],
	  "globally_enabled": {"running": false, "staging": false},
	  "relationships": {
	    "running_spaces": {"data": [{"guid": "2a96d32c-d50d-4bce-b4b7-b38176827554"}]},
	    "staging_spaces": {"data": []}
	  }
	}`), &rec))
	assert.Equal(t, "internal-https", rec.Name)
	assert.False(t, rec.GloballyEnabled.Running)
	assert.Equal(t, []string{"2a96d32c-d50d-4bce-b4b7-b38176827554"}, rec.Relationships.RunningSpaces.guids())
	assert.Empty(t, rec.Relationships.StagingSpaces.guids())

	rules := rec.ruleDicts()
	require.Len(t, rules, 3)
	assert.Equal(t, map[string]any{"protocol": "tcp", "destination": "10.0.0.0/8", "ports": "443,8443", "type": nil, "code": nil, "description": "internal https", "log": nil}, rules[0])
	// Code 0 is a value, not a missing one.
	assert.Equal(t, map[string]any{"protocol": "icmp", "destination": "0.0.0.0/0", "ports": nil, "type": int64(8), "code": int64(0), "description": nil, "log": nil}, rules[1])
	assert.Equal(t, map[string]any{"protocol": "all", "destination": "192.168.0.0/16", "ports": nil, "type": nil, "code": nil, "description": nil, "log": true}, rules[2])

	// Synthetic: a group that applies everywhere.
	rec = securityGroupRecord{}
	require.NoError(t, json.Unmarshal([]byte(`{"guid":"g","name":"dns","globally_enabled":{"running":true,"staging":true},"rules":[]}`), &rec))
	assert.True(t, rec.GloballyEnabled.Running)
	assert.True(t, rec.GloballyEnabled.Staging)
	assert.Empty(t, rec.ruleDicts())
}

func TestFeatureFlagRecord(t *testing.T) {
	// Measured: /v3/feature_flags of Cloud Foundry (API 3.240.0), 2026-12-24:
	// a flag that was set, and one that was never changed and has no time.
	var recs []featureFlagRecord
	require.NoError(t, json.Unmarshal([]byte(`[
	  {"name":"diego_cnb","enabled":true,"updated_at":"2026-12-24T17:20:46Z","custom_error_message":null},
	  {"name":"app_scaling","enabled":true,"updated_at":null,"custom_error_message":null}]`), &recs))
	require.Len(t, recs, 2)
	assert.Equal(t, "diego_cnb", recs[0].Name)
	assert.True(t, recs[0].Enabled)
	require.NotNil(t, recs[0].UpdatedAt)
	assert.Equal(t, time.Date(2026, 12, 24, 17, 20, 46, 0, time.UTC), recs[0].UpdatedAt.UTC())
	assert.Nil(t, recs[1].UpdatedAt)
	// Synthetic: a flag that is off.
	var off featureFlagRecord
	require.NoError(t, json.Unmarshal([]byte(`{"name":"user_org_creation","enabled":false,"updated_at":null}`), &off))
	assert.False(t, off.Enabled)
}
