// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/aiven/connection"
)

// Synthetic: two projects sharing a service name and one refusing its service
// list; no live account showed this.
func discoveryRoutes() map[string]route {
	return map[string]route{
		"/v1/project":                {body: `{"projects":[{"project_name":"prod"},{"project_name":"locked"},{"project_name":"stage"}]}`},
		"/v1/project/prod/service":   {body: `{"services":[{"service_name":"pg","service_type":"pg","plan":"business-4"}]}`},
		"/v1/project/stage/service":  {body: `{"services":[{"service_name":"pg","service_type":"pg","plan":"startup-4"}]}`},
		"/v1/project/locked/service": {status: 403, body: `{"message":"Forbidden","errors":[]}`},
	}
}

func discoverIDs(t *testing.T, targets ...string) ([]string, *inventory.Inventory, *fakeAPI) {
	api, runtime := newFakeAPI(t, discoveryRoutes())
	aivenConn(runtime).Conf.Discover = &inventory.Discovery{Targets: targets}
	inv, err := Discover(runtime)
	require.NoError(t, err)
	ids := []string{}
	for _, a := range inv.GetSpec().GetAssets() {
		ids = append(ids, a.PlatformIds...)
	}
	return ids, inv, api
}

func TestDiscoverTargets(t *testing.T) {
	const prefix = "//platformid.api.mondoo.app/runtime/aiven/project/"
	projects := []string{prefix + "prod", prefix + "locked", prefix + "stage"}
	services := []string{prefix + "prod/service/pg", prefix + "stage/service/pg"}

	ids, _, api := discoverIDs(t, "auto")
	assert.Equal(t, projects, ids)
	assert.Equal(t, 0, api.hitCount("/v1/project/prod/service"), "auto does not list services")

	ids, _, _ = discoverIDs(t, "services")
	assert.Equal(t, services, ids, "a project refusing its services is skipped")

	ids, _, _ = discoverIDs(t, "all")
	assert.ElementsMatch(t, append(projects, services...), ids)

	ids, _, _ = discoverIDs(t)
	assert.Empty(t, ids)
}

func TestDiscoverWithoutProjectAccess(t *testing.T) {
	// Synthetic: per https://api.aiven.io/doc/#section/Responses/Failed-responses
	_, runtime := newFakeAPI(t, map[string]route{"/v1/project": {status: 403, body: `{"message":"Forbidden","errors":[]}`}})
	aivenConn(runtime).Conf.Discover = &inventory.Discovery{Targets: []string{"auto"}}
	inv, err := Discover(runtime)
	require.NoError(t, err, "the account asset can still be scanned")
	assert.Nil(t, inv)
}

// A discovered asset binds aiven.project and aiven.service to itself.
func TestDiscoveredAssetScope(t *testing.T) {
	_, inv, _ := discoverIDs(t, "services")
	stage := inv.Spec.Assets[1]
	assert.Equal(t, connection.PlatformService, stage.Platform.Name)
	cfg := stage.Connections[0]
	assert.Empty(t, cfg.GetDiscover().GetTargets(), "a child does not discover again")

	_, runtime := newFakeAPI(t, discoveryRoutes())
	aivenConn(runtime).Conf = cfg
	_, res, err := initAivenService(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, "startup-4", res.(*mqlAivenService).Plan.Data, "the stage service, not prod's of the same name")
	_, res, err = initAivenProject(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, "stage", res.(*mqlAivenProject).Name.Data)
}
