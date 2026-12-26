// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func fixtureApps(t *testing.T, requests *[]string) (web *mqlCloudfoundryApp, api *mqlCloudfoundryApp) {
	t.Helper()
	root, err := rootOf(fixtureRuntime(t, requests))
	require.NoError(t, err)
	apps := root.GetApps()
	require.NoError(t, apps.Error)
	require.Len(t, apps.Data, 2)
	return apps.Data[0].(*mqlCloudfoundryApp), apps.Data[1].(*mqlCloudfoundryApp)
}

func TestApps(t *testing.T) {
	web, api := fixtureApps(t, nil)
	assert.Equal(t, appWeb, web.Id.Data)
	assert.Equal(t, "web", web.Name.Data)
	assert.Equal(t, "STARTED", web.State.Data)
	assert.Equal(t, "docker", web.LifecycleType.Data)
	assert.Empty(t, web.BuildpackNames.Data)
	// A docker app asks for no stack.
	assert.True(t, web.StackName.State&plugin.StateIsNull != 0)
	stack := web.GetStack()
	require.NoError(t, stack.Error)
	assert.Nil(t, stack.Data)
	assert.Empty(t, web.GetBuildpacks().Data)
	assert.Equal(t, "STOPPED", api.State.Data)

	space := web.GetSpace()
	require.NoError(t, space.Error)
	assert.Equal(t, "prod", space.Data.Name.Data)

	procs := web.GetProcesses()
	require.NoError(t, procs.Error)
	require.Len(t, procs.Data, 1)
	p := procs.Data[0].(*mqlCloudfoundryProcess)
	assert.Equal(t, "web", p.Type.Data)
	assert.Equal(t, int64(2), p.InstanceCount.Data)
	// The deprecated name still answers with the same number.
	assert.Equal(t, int64(2), p.Instances.Data)
	assert.Equal(t, int64(128), p.MemoryMb.Data)
	assert.Equal(t, int64(1024), p.DiskMb.Data)
	assert.Equal(t, "port", p.HealthCheckType.Data)
	assert.Same(t, web, p.GetApp().Data)
	// The other app's process has its own limits.
	apiProcs := api.GetProcesses()
	require.Len(t, apiProcs.Data, 1)
	assert.Equal(t, int64(64), apiProcs.Data[0].(*mqlCloudfoundryProcess).MemoryMb.Data)
}

func TestAppLifecycleRecord(t *testing.T) {
	// Measured: a buildpack app on Cloud Foundry (API 3.240.0), 2026-12-24,
	// for which the foundation picked the buildpack.
	var rec appRecord
	require.NoError(t, json.Unmarshal([]byte(`{"guid":"6ede0ef7-96e0-4333-970d-7564269ae466","name":"hello-js","state":"STARTED",
	  "lifecycle":{"type":"buildpack","data":{"buildpacks":[],"stack":"cflinuxfs4"}},
	  "relationships":{"space":{"data":{"guid":"047ef978-d62e-4ad9-ad06-cecace38bbc7"}},"current_droplet":{"data":{"guid":"897755e8-0f17-4215-a756-ae0c76f8dada"}}}}`), &rec))
	assert.Equal(t, "buildpack", rec.Lifecycle.Type)
	assert.Empty(t, rec.Lifecycle.Data.Buildpacks)
	assert.Equal(t, llx.StringData("cflinuxfs4"), stringOrNil(rec.Lifecycle.Data.Stack))
	assert.Equal(t, "047ef978-d62e-4ad9-ad06-cecace38bbc7", rec.Relationships.Space.guid())

	// Measured: the same kind of app on Korifi 0.18.0, pushed with a buildpack
	// named: Korifi states no stack.
	rec = appRecord{}
	require.NoError(t, json.Unmarshal([]byte(`{"lifecycle":{"type":"buildpack","data":{"buildpacks":["paketo-buildpacks/procfile"]}}}`), &rec))
	assert.Equal(t, []string{"paketo-buildpacks/procfile"}, rec.Lifecycle.Data.Buildpacks)
	assert.Equal(t, llx.NilData, stringOrNil(rec.Lifecycle.Data.Stack))
}

func TestAppDroplet(t *testing.T) {
	var requests []string
	web, api := fixtureApps(t, &requests)
	droplet := web.GetDroplet()
	require.NoError(t, droplet.Error)
	require.NotNil(t, droplet.Data)
	assert.Equal(t, "STAGED", droplet.Data.State.Data)
	assert.Equal(t, "nginxinc/nginx-unprivileged:1.27", droplet.Data.Image.Data)
	assert.Empty(t, droplet.Data.Buildpacks.Data)

	// An app that was never started has no droplet: null, not an error.
	none := api.GetDroplet()
	require.NoError(t, none.Error)
	assert.Nil(t, none.Data)
	assert.True(t, none.State&plugin.StateIsNull != 0)
}

func TestDropletBuildpacks(t *testing.T) {
	// Measured: the current droplet of a Node.js app on Cloud Foundry
	// (API 3.240.0), 2026-12-24.
	var rec dropletRecord
	require.NoError(t, json.Unmarshal([]byte(`{"guid":"897755e8-0f17-4215-a756-ae0c76f8dada","state":"STAGED","error":null,
	  "lifecycle":{"type":"buildpack","data":{}},
	  "buildpacks":[{"name":"nodejs_buildpack","detect_output":"nodejs","buildpack_name":"nodejs","version":"1.9.10"}],
	  "stack":"cflinuxfs4","image":null,"process_types":{"web":"node ./index.js"}}`), &rec))
	assert.Equal(t, llx.NilData, stringOrNil(rec.Image))
	assert.Equal(t, llx.StringData("cflinuxfs4"), stringOrNil(rec.Stack))
	assert.Equal(t, []any{map[string]any{"name": "nodejs_buildpack", "version": "1.9.10", "buildpackName": "nodejs", "detectOutput": "nodejs"}}, rec.buildpackDicts())

	// Synthetic: a buildpack given by its address, which has no version.
	rec = dropletRecord{}
	require.NoError(t, json.Unmarshal([]byte(`{"buildpacks":[{"name":"https://github.com/example/custom"}]}`), &rec))
	assert.Equal(t, []any{map[string]any{"name": "https://github.com/example/custom", "version": nil, "buildpackName": nil, "detectOutput": nil}}, rec.buildpackDicts())
}

func TestAppAccess(t *testing.T) {
	web, api := fixtureApps(t, nil)
	ssh := web.GetSshEnabled()
	require.NoError(t, ssh.Error)
	assert.False(t, ssh.Data)

	vars := web.GetEnvironmentVariableNames()
	require.NoError(t, vars.Error)
	assert.Equal(t, []any{"LOG_LEVEL"}, vars.Data)

	// A refusal is an error with its kind, not an empty list.
	refused := api.GetEnvironmentVariableNames()
	assert.ErrorIs(t, refused.Error, llx.ErrForbidden)
}

func TestVariableNames(t *testing.T) {
	// Synthetic: values of every JSON type, which are never decoded.
	got, err := variableNames(json.RawMessage(`{"ZED":"1","DATABASE_URL":"postgres://u:p@db/x","NESTED":{"a":[1,2]},"EMPTY":null}`))
	require.NoError(t, err)
	assert.Equal(t, []string{"DATABASE_URL", "EMPTY", "NESTED", "ZED"}, got)
	// Measured: an app without variables answers {"var":{}}.
	got, err = variableNames(json.RawMessage(`{}`))
	require.NoError(t, err)
	assert.Empty(t, got)
	got, err = variableNames(nil)
	require.NoError(t, err)
	assert.Empty(t, got)
	_, err = variableNames(json.RawMessage(`["not","a","map"]`))
	assert.Error(t, err)
}

func TestRoutes(t *testing.T) {
	web, api := fixtureApps(t, nil)
	routes := web.GetRoutes()
	require.NoError(t, routes.Error)
	require.Len(t, routes.Data, 1)
	r := routes.Data[0].(*mqlCloudfoundryRoute)
	assert.Equal(t, "web", r.Host.Data)
	assert.Equal(t, "web.apps-127-0-0-1.nip.io", r.Url.Data)
	assert.Equal(t, "http", r.Protocol.Data)
	// An http route has no port of its own.
	assert.True(t, r.Port.State&plugin.StateIsNull != 0)
	assert.Equal(t, []any{map[string]any{"appId": appWeb, "processType": "web", "port": int64(8080), "protocol": "http1"}}, r.Destinations.Data)

	domain := r.GetDomain()
	require.NoError(t, domain.Error)
	assert.Equal(t, "apps-127-0-0-1.nip.io", domain.Data.Name.Data)
	assert.Equal(t, "prod", r.GetSpace().Data.Name.Data)
	assert.Equal(t, []string{"web"}, names(t, r.GetApps().Data, func(a *mqlCloudfoundryApp) string { return a.Name.Data }))

	// The route of the app that never started has a destination without a port.
	apiRoutes := api.GetRoutes()
	require.Len(t, apiRoutes.Data, 1)
	dest := apiRoutes.Data[0].(*mqlCloudfoundryRoute).Destinations.Data[0].(map[string]any)
	assert.Equal(t, appAPI, dest["appId"])
	assert.Nil(t, dest["port"])
	assert.Nil(t, dest["protocol"])
}

func TestRouteAppGUIDs(t *testing.T) {
	// Synthetic: a route to two processes of one app and to a second app,
	// and a tcp route with a port.
	var rec routeRecord
	require.NoError(t, json.Unmarshal([]byte(`{"guid":"r1","protocol":"tcp","port":61001,"destinations":[
	  {"app":{"guid":"a1","process":{"type":"web"}},"port":8080},
	  {"app":{"guid":"a1","process":{"type":"api"}},"port":9000},
	  {"app":{"guid":"a2","process":{"type":"web"}}}]}`), &rec))
	assert.Equal(t, []string{"a1", "a2"}, rec.appGUIDs())
	assert.Equal(t, llx.IntData(61001), intOrNil(rec.Port))
	// A route without an app.
	assert.Empty(t, (&routeRecord{}).appGUIDs())
}

func TestServiceInstancesAndBindings(t *testing.T) {
	web, api := fixtureApps(t, nil)
	bindings := web.GetServiceBindings()
	require.NoError(t, bindings.Error)
	require.Len(t, bindings.Data, 1)
	b := bindings.Data[0].(*mqlCloudfoundryServiceBinding)
	assert.Equal(t, "app", b.Type.Data)
	assert.True(t, b.Name.State&plugin.StateIsNull != 0)
	assert.Same(t, web, b.GetApp().Data)

	instance := b.GetServiceInstance()
	require.NoError(t, instance.Error)
	assert.Equal(t, "legacy-db", instance.Data.Name.Data)
	assert.Equal(t, "user-provided", instance.Data.Type.Data)
	assert.Equal(t, "succeeded", instance.Data.State.Data)
	assert.Equal(t, "prod", instance.Data.GetSpace().Data.Name.Data)
	back := instance.Data.GetBindings()
	require.NoError(t, back.Error)
	assert.Equal(t, []any{b}, back.Data)

	assert.Empty(t, api.GetServiceBindings().Data)
}

func TestServiceKeyRecord(t *testing.T) {
	// Synthetic: a service key as the Cloud Controller documents it: it
	// belongs to no app.
	var rec serviceBindingRecord
	require.NoError(t, json.Unmarshal([]byte(`{"guid":"k1","name":"deploy-key","type":"key","relationships":{"service_instance":{"data":{"guid":"s1"}}}}`), &rec))
	assert.Equal(t, "key", rec.Type)
	assert.Equal(t, "", rec.Relationships.App.guid())
	assert.Equal(t, "s1", rec.Relationships.ServiceInstance.guid())
	require.NotNil(t, rec.Name)
	assert.Equal(t, "deploy-key", *rec.Name)
}
