// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"testing"

	iaas "github.com/stackitcloud/stackit-sdk-go/services/iaas/v2api"
	resourcemanager "github.com/stackitcloud/stackit-sdk-go/services/resourcemanager/v0api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Every payload in this file is synthetic, shaped after the SDK's iaas v2
// models (Project, NetworkArea, RegionalArea, ProjectListResponse,
// RouteListResponse). No live account was checked.
const (
	// fakeOrgID is shared with iam_test.go.
	fakeAreaID = "1d2c3b4a-5f6e-4a7b-8c9d-0e1f2a3b4c5d"

	areaPath         = "GET /v2/organizations/" + fakeOrgID + "/network-areas/" + fakeAreaID
	areaProjectsPath = areaPath + "/projects"
	areaRegionPath   = areaPath + "/regions/" + fakeRegion
	areaRoutesPath   = areaRegionPath + "/routes"

	projectInArea = `{"areaId":"` + fakeAreaID + `","id":"` + fakeProjectID + `","status":"CREATED","projectType":"SNA"}`
	areaRecord    = `{"id":"` + fakeAreaID + `","name":"corp-backbone","projectCount":3,` +
		`"createdAt":"2025-02-01T08:00:00Z","updatedAt":"2025-06-01T09:30:00Z","labels":{"env":"prod"}}`
	areaRegionRecord = `{"status":"CREATED","ipv4":{"defaultNameservers":["10.20.0.2","10.20.0.3"],` +
		`"defaultPrefixLen":25,"minPrefixLen":24,"maxPrefixLen":29,"transferNetwork":"10.255.0.0/24",` +
		`"networkRanges":[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","prefix":"10.20.0.0/16"},` +
		`{"id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","prefix":"10.30.0.0/16"}]}}`
)

// projectUnderOrg builds the connected project with an ancestry chain that
// names fakeOrgID, as stackit.project() leaves it.
func projectUnderOrg(t *testing.T, runtime *plugin.Runtime) *mqlStackitProject {
	t.Helper()
	p := newProject(t, runtime)
	p.cacheParents = []resourcemanager.ParentListInner{
		{Id: "f0f0f0f0-0000-4000-8000-000000000001", ContainerId: "folder-x1", Type: resourcemanager.PARENTLISTINNERTYPE_FOLDER},
		{Id: fakeOrgID, ContainerId: "organization-x1", Type: resourcemanager.PARENTLISTINNERTYPE_ORGANIZATION},
	}
	return p
}

func TestProjectAreaID(t *testing.T) {
	decode := func(payload string) *iaas.Project {
		var p iaas.Project
		require.NoError(t, json.Unmarshal([]byte(payload), &p))
		return &p
	}
	// Synthetic: a project attached to an area of its organization.
	assert.Equal(t, fakeAreaID, projectAreaID(decode(projectInArea)))
	// Synthetic: projects in the platform's static areas name no organization area.
	assert.Equal(t, "", projectAreaID(decode(`{"areaId":"PUBLIC","id":"`+fakeProjectID+`","status":"CREATED"}`)))
	assert.Equal(t, "", projectAreaID(decode(`{"areaId":"SCHWARZ","id":"`+fakeProjectID+`","status":"CREATED"}`)))
	// Synthetic: the IaaS API has no record of the project.
	assert.Equal(t, "", projectAreaID(nil))
}

func TestNetworkRangePrefixes(t *testing.T) {
	// Synthetic: ranges keep API order, and a range without a prefix is left out.
	var v4 iaas.RegionalAreaIPv4
	require.NoError(t, json.Unmarshal([]byte(`{"defaultPrefixLen":25,"minPrefixLen":24,"maxPrefixLen":29,`+
		`"transferNetwork":"10.255.0.0/24","networkRanges":[{"prefix":"10.30.0.0/16"},{"prefix":""},{"prefix":"10.20.0.0/16"}]}`), &v4))
	assert.Equal(t, []string{"10.30.0.0/16", "10.20.0.0/16"}, networkRangePrefixes(v4.GetNetworkRanges()))
	assert.Empty(t, networkRangePrefixes(nil))
}

func TestProjectNetworkArea(t *testing.T) {
	// Synthetic: an SNA project in an area configured in the connection's region.
	t.Run("area and regional fields", func(t *testing.T) {
		runtime, api := fakeRuntime(t, map[string]fakeAnswer{
			iaasProjectPath:  json200(projectInArea),
			areaPath:         json200(areaRecord),
			areaRegionPath:   json200(areaRegionRecord),
			areaProjectsPath: json200(`{"items":["` + fakeProjectID + `","2a2a2a2a-2222-4222-8222-222222222222"]}`),
			areaRoutesPath: json200(`{"items":[` +
				`{"id":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","destination":{"type":"cidrv4","value":"192.168.0.0/16"},"nexthop":{"type":"ipv4","value":"10.255.0.10"}},` +
				`{"id":"dddddddd-dddd-4ddd-8ddd-dddddddddddd","destination":{"type":"cidrv4","value":"0.0.0.0/0"},"nexthop":{"type":"internet"}}]}`),
		})
		area := projectUnderOrg(t, runtime).GetNetworkArea()
		require.NoError(t, area.Error)
		require.NotNil(t, area.Data)
		a := area.Data

		assert.Equal(t, fakeAreaID, a.Id.Data)
		assert.Equal(t, "corp-backbone", a.Name.Data)
		assert.Equal(t, int64(3), a.ProjectCount.Data)
		require.NotNil(t, a.CreatedAt.Data)
		assert.Equal(t, "2025-02-01T08:00:00Z", a.CreatedAt.Data.UTC().Format("2006-01-02T15:04:05Z"))
		require.NotNil(t, a.UpdatedAt.Data)
		assert.Equal(t, "2025-06-01T09:30:00Z", a.UpdatedAt.Data.UTC().Format("2006-01-02T15:04:05Z"))
		assert.Equal(t, map[string]any{"env": "prod"}, a.Labels.Data)

		assert.Equal(t, "CREATED", a.GetState().Data)
		assert.Equal(t, []any{"10.20.0.0/16", "10.30.0.0/16"}, a.GetNetworkRanges().Data)
		assert.Equal(t, "10.255.0.0/24", a.GetTransferNetwork().Data)
		assert.Equal(t, []any{"10.20.0.2", "10.20.0.3"}, a.GetDefaultNameservers().Data)
		assert.Equal(t, int64(25), a.GetDefaultPrefixLength().Data)
		assert.Equal(t, int64(24), a.GetMinPrefixLength().Data)
		assert.Equal(t, int64(29), a.GetMaxPrefixLength().Data)
		assert.Equal(t, 1, api.count(areaRegionPath), "the regional fields share one GetNetworkAreaRegion call")

		projects := a.GetProjectIds()
		require.NoError(t, projects.Error)
		assert.Equal(t, []any{fakeProjectID, "2a2a2a2a-2222-4222-8222-222222222222"}, projects.Data)

		routes := a.GetRoutes()
		require.NoError(t, routes.Error)
		require.Len(t, routes.Data, 2)
		first := routes.Data[0].(*mqlStackitRoutingTableRoute)
		assert.Equal(t, "192.168.0.0/16", first.Destination.Data)
		assert.Equal(t, "ipv4", first.NexthopType.Data)
		assert.Equal(t, "10.255.0.10", first.NexthopValue.Data)
		assert.False(t, first.NexthopInternet.Data)
		second := routes.Data[1].(*mqlStackitRoutingTableRoute)
		assert.Equal(t, "0.0.0.0/0", second.Destination.Data)
		assert.True(t, second.NexthopInternet.Data)
	})

	// Synthetic: a project in a static area. No route answers the area
	// endpoints, so asking them would fail the test.
	t.Run("static area is null", func(t *testing.T) {
		runtime, _ := fakeRuntime(t, map[string]fakeAnswer{
			iaasProjectPath: json200(`{"areaId":"PUBLIC","id":"` + fakeProjectID + `","status":"CREATED","projectType":"Public"}`),
		})
		area := projectUnderOrg(t, runtime).GetNetworkArea()
		require.NoError(t, area.Error)
		assert.True(t, area.IsNull())
	})

	// Synthetic: a project whose record carries no ancestry chain.
	t.Run("no organization is null", func(t *testing.T) {
		runtime, _ := fakeRuntime(t, map[string]fakeAnswer{iaasProjectPath: json200(projectInArea)})
		area := newProject(t, runtime).GetNetworkArea()
		require.NoError(t, area.Error)
		assert.True(t, area.IsNull())
	})

	// Synthetic: a credential that reads the project but not the area.
	t.Run("refused area is a Forbidden error", func(t *testing.T) {
		runtime, _ := fakeRuntime(t, map[string]fakeAnswer{
			iaasProjectPath: json200(projectInArea),
			areaPath:        jsonStatus(http.StatusForbidden),
		})
		area := projectUnderOrg(t, runtime).GetNetworkArea()
		require.Error(t, area.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(area.Error))
	})
}

func TestNetworkAreaRegion(t *testing.T) {
	newArea := func(t *testing.T, routes map[string]fakeAnswer) *mqlStackitNetworkArea {
		t.Helper()
		routes[iaasProjectPath] = json200(projectInArea)
		routes[areaPath] = json200(areaRecord)
		runtime, _ := fakeRuntime(t, routes)
		area := projectUnderOrg(t, runtime).GetNetworkArea()
		require.NoError(t, area.Error)
		require.NotNil(t, area.Data)
		return area.Data
	}

	// Synthetic: an area with no configuration in the connection's region.
	// The route list is not requested: no route answers it.
	t.Run("unconfigured region reads as null and has no routes", func(t *testing.T) {
		a := newArea(t, map[string]fakeAnswer{areaRegionPath: jsonStatus(http.StatusNotFound)})

		state := a.GetState()
		require.NoError(t, state.Error)
		assert.True(t, state.IsNull())
		ranges := a.GetNetworkRanges()
		require.NoError(t, ranges.Error)
		assert.True(t, ranges.IsNull())
		transfer := a.GetTransferNetwork()
		require.NoError(t, transfer.Error)
		assert.True(t, transfer.IsNull())
		nameservers := a.GetDefaultNameservers()
		require.NoError(t, nameservers.Error)
		assert.True(t, nameservers.IsNull())
		assert.True(t, a.GetDefaultPrefixLength().IsNull(), "an unread prefix length must be null, not 0")
		assert.True(t, a.GetMinPrefixLength().IsNull())
		assert.True(t, a.GetMaxPrefixLength().IsNull())

		routes := a.GetRoutes()
		require.NoError(t, routes.Error)
		assert.Empty(t, routes.Data)
	})

	// Synthetic: a regional record without an IPv4 block or a status.
	t.Run("record without ipv4 block is null", func(t *testing.T) {
		a := newArea(t, map[string]fakeAnswer{areaRegionPath: json200(`{}`)})

		assert.True(t, a.GetState().IsNull())
		assert.True(t, a.GetTransferNetwork().IsNull())
		assert.True(t, a.GetNetworkRanges().IsNull())
	})

	// Synthetic: a credential that reads the area but not its regions.
	t.Run("refused region is a Forbidden error", func(t *testing.T) {
		a := newArea(t, map[string]fakeAnswer{areaRegionPath: jsonStatus(http.StatusForbidden)})

		transfer := a.GetTransferNetwork()
		require.Error(t, transfer.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(transfer.Error))
		routes := a.GetRoutes()
		require.Error(t, routes.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(routes.Error))
	})

	// Synthetic: the refusal is kept, so the other regional fields do not
	// send the refused request again.
	t.Run("refused region is requested once", func(t *testing.T) {
		runtime, api := fakeRuntime(t, map[string]fakeAnswer{
			iaasProjectPath: json200(projectInArea),
			areaPath:        json200(areaRecord),
			areaRegionPath:  jsonStatus(http.StatusForbidden),
		})
		area := projectUnderOrg(t, runtime).GetNetworkArea()
		require.NoError(t, area.Error)
		require.NotNil(t, area.Data)

		require.Error(t, area.Data.GetState().Error)
		ranges := area.Data.GetNetworkRanges()
		require.Error(t, ranges.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(ranges.Error))
		require.Error(t, area.Data.GetRoutes().Error)
		assert.Equal(t, 1, api.count(areaRegionPath))
	})

	// Synthetic: a credential that reads the region but not its routes or
	// the attached projects.
	t.Run("refused routes and projects are Forbidden errors", func(t *testing.T) {
		a := newArea(t, map[string]fakeAnswer{
			areaRegionPath:   json200(areaRegionRecord),
			areaRoutesPath:   jsonStatus(http.StatusForbidden),
			areaProjectsPath: jsonStatus(http.StatusForbidden),
		})

		routes := a.GetRoutes()
		require.Error(t, routes.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(routes.Error))
		projects := a.GetProjectIds()
		require.Error(t, projects.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(projects.Error))
	})
}
