// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/utils/syncx"
	"google.golang.org/api/dns/v1"
)

func TestManagedZoneDnssecNonExistence(t *testing.T) {
	t.Run("nil config returns empty", func(t *testing.T) {
		assert.Equal(t, "", managedZoneDnssecNonExistence(nil))
	})
	t.Run("value is returned", func(t *testing.T) {
		assert.Equal(t, "nsec3", managedZoneDnssecNonExistence(&dns.ManagedZoneDnsSecConfig{NonExistence: "nsec3"}))
	})
}

// runtimeWithManagedZones is a runtime for an asset with these platform ids,
// whose project's DNS service has already listed two zones: "testzone" (id
// 1111) and "otherzone" (id 2222).
func runtimeWithManagedZones(t *testing.T, platformIds ...string) (*plugin.Runtime, []any) {
	t.Helper()
	conn, err := connection.NewGcpConnection(1, &inventory.Asset{PlatformIds: platformIds}, &inventory.Config{
		Type:    "gcp",
		Options: map[string]string{"project-id": testProjectId},
	})
	require.NoError(t, err)
	runtime := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &testCallbacks{},
	}

	svcRes, err := CreateResource(runtime, "gcp.project.dnsService", map[string]*llx.RawData{
		"projectId": llx.StringData(testProjectId),
	})
	require.NoError(t, err)
	zones := []any{}
	for _, z := range []struct{ id, name string }{{"1111", "testzone"}, {"2222", "otherzone"}} {
		zone, err := CreateResource(runtime, "gcp.project.dnsService.managedzone", map[string]*llx.RawData{
			"id":        llx.StringData(z.id),
			"name":      llx.StringData(z.name),
			"projectId": llx.StringData(testProjectId),
		})
		require.NoError(t, err)
		zones = append(zones, zone)
	}
	svcRes.(*mqlGcpProjectDnsService).ManagedZones = plugin.TValue[[]any]{Data: zones, State: plugin.StateIsSet}
	return runtime, zones
}

func TestInitManagedZone(t *testing.T) {
	// Discovery ends a zone asset's platform id with the zone's numeric id.
	t.Run("discovered zone asset resolves by its platform id", func(t *testing.T) {
		runtime, zones := runtimeWithManagedZones(t,
			connection.NewResourcePlatformID("cloud-dns", testProjectId, "global", "zone", "2222"))

		_, res, err := initGcpProjectDnsServiceManagedzone(runtime, map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Same(t, zones[1], res)
	})

	t.Run("explicit name resolves by name", func(t *testing.T) {
		runtime, zones := runtimeWithManagedZones(t)

		_, res, err := initGcpProjectDnsServiceManagedzone(runtime, map[string]*llx.RawData{
			"name":      llx.StringData("otherzone"),
			"projectId": llx.StringData(testProjectId),
		})
		require.NoError(t, err)
		assert.Same(t, zones[1], res)
	})

	t.Run("unknown zone is an error", func(t *testing.T) {
		runtime, _ := runtimeWithManagedZones(t,
			connection.NewResourcePlatformID("cloud-dns", testProjectId, "global", "zone", "9999"))

		_, res, err := initGcpProjectDnsServiceManagedzone(runtime, map[string]*llx.RawData{})
		require.Error(t, err)
		assert.Nil(t, res)
	})
}

func TestManagedZoneCloudLoggingEnabledFromList(t *testing.T) {
	// A public zone the list returned no logging config for is reported as not
	// logging without another API call.
	t.Run("no listed config", func(t *testing.T) {
		zone := &mqlGcpProjectDnsServiceManagedzone{}
		got, err := zone.cloudLoggingEnabled()
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("listed config with logging on", func(t *testing.T) {
		zone := &mqlGcpProjectDnsServiceManagedzone{}
		zone.cacheCloudLoggingConfig = &dns.ManagedZoneCloudLoggingConfig{EnableLogging: true}
		got, err := zone.cloudLoggingEnabled()
		require.NoError(t, err)
		assert.True(t, got)
	})
}

// zoneListedWithLoggingConfig is a zone as managedZones.list returns it: the
// cloudLoggingConfig block is there, enableLogging is not. managedZones.get
// for it is served with the given status and body.
func zoneListedWithLoggingConfig(t *testing.T, status int, body string) *mqlGcpProjectDnsServiceManagedzone {
	t.Helper()
	env := setupTestEnv(t, []string{dns.CloudPlatformReadOnlyScope})
	env.Mux.HandleFunc("/dns/v1/projects/test-project/managedZones/testzone", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "cloudLoggingConfig", r.URL.Query().Get("fields"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	res, err := CreateResource(env.Runtime, "gcp.project.dnsService.managedzone", map[string]*llx.RawData{
		"id":        llx.StringData("1111"),
		"name":      llx.StringData("testzone"),
		"projectId": llx.StringData(testProjectId),
	})
	require.NoError(t, err)
	zone := res.(*mqlGcpProjectDnsServiceManagedzone)
	zone.cacheCloudLoggingConfig = &dns.ManagedZoneCloudLoggingConfig{Kind: "dns#managedZoneCloudLoggingConfig"}
	return zone
}

func TestManagedZoneCloudLoggingEnabledFromGet(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	// Measured: managedZones.get for a public zone created with
	// --log-dns-queries, 2026-12-21.
	t.Run("logging on", func(t *testing.T) {
		zone := zoneListedWithLoggingConfig(t, http.StatusOK, `{"cloudLoggingConfig":{"enableLogging":true,"kind":"dns#managedZoneCloudLoggingConfig"}}`)
		got := zone.GetCloudLoggingEnabled()
		require.NoError(t, got.Error)
		assert.True(t, got.Data)
	})

	t.Run("logging off", func(t *testing.T) {
		zone := zoneListedWithLoggingConfig(t, http.StatusOK, `{"cloudLoggingConfig":{"kind":"dns#managedZoneCloudLoggingConfig"}}`)
		got := zone.GetCloudLoggingEnabled()
		require.NoError(t, got.Error)
		assert.False(t, got.Data)
	})

	// Synthetic: no target refused managedZones.get.
	denied := `{"error":{"code":403,"message":"Forbidden","status":"PERMISSION_DENIED"}}`
	t.Run("refused without structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		got := zoneListedWithLoggingConfig(t, http.StatusForbidden, denied).GetCloudLoggingEnabled()
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})

	t.Run("refused with structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		got := zoneListedWithLoggingConfig(t, http.StatusForbidden, denied).GetCloudLoggingEnabled()
		require.Error(t, got.Error)
		assert.True(t, errors.Is(got.Error, llx.ErrForbidden))
	})
}

func TestPrivateZoneQueryLogging(t *testing.T) {
	const own = "https://www.googleapis.com/compute/v1/projects/acme-platform/global/networks/"
	const other = "https://www.googleapis.com/compute/v1/projects/acme-shared/global/networks/"
	logged := map[string]bool{"prod": true, "staging": true}

	assert.Equal(t, new(true), privateZoneQueryLogging("acme-platform", []string{own + "prod", own + "staging"}, logged))
	assert.Equal(t, new(false), privateZoneQueryLogging("acme-platform", []string{own + "prod", own + "dev"}, logged))
	assert.Nil(t, privateZoneQueryLogging("acme-platform", []string{own + "prod", other + "prod"}, logged), "another project's policy is not read")
	assert.Equal(t, new(false), privateZoneQueryLogging("acme-platform", []string{other + "prod", own + "dev"}, logged))
	assert.Nil(t, privateZoneQueryLogging("acme-platform", nil, logged), "no network can see the zone")
}

func TestPrivateZoneCloudLoggingEnabled(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	// Synthetic: one private zone and the project's DNS server policies.
	get := func(t *testing.T, status int, body string) *plugin.TValue[bool] {
		env := setupTestEnv(t, []string{dns.CloudPlatformReadOnlyScope})
		env.Mux.HandleFunc("/dns/v1/projects/test-project/policies", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
		newTestDnsService(t, env)
		zone := &mqlGcpProjectDnsServiceManagedzone{
			MqlRuntime: env.Runtime,
			ProjectId:  plugin.TValue[string]{Data: testProjectId, State: plugin.StateIsSet},
			Visibility: plugin.TValue[string]{Data: "private", State: plugin.StateIsSet},
		}
		zone.cacheAuthorizedNetworkUrls = []string{"https://www.googleapis.com/compute/v1/projects/test-project/global/networks/prod"}
		return zone.GetCloudLoggingEnabled()
	}
	policy := func(logging string) string {
		return `{"policies":[{"id":"1","name":"p","enableLogging":` + logging + `,"networks":[{"networkUrl":"https://www.googleapis.com/compute/v1/projects/test-project/global/networks/prod"}]}]}`
	}
	denied := `{"error":{"code":403,"message":"Forbidden","status":"PERMISSION_DENIED"}}`

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	got := get(t, http.StatusOK, policy("true"))
	require.NoError(t, got.Error)
	assert.True(t, got.Data)

	for _, body := range []string{policy("false"), `{"policies":[]}`} {
		got = get(t, http.StatusOK, body)
		require.NoError(t, got.Error)
		assert.False(t, got.IsNull())
		assert.False(t, got.Data)
	}

	got = get(t, http.StatusForbidden, denied)
	require.NoError(t, got.Error)
	assert.True(t, got.IsNull())

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	assert.ErrorIs(t, get(t, http.StatusForbidden, denied).Error, llx.ErrForbidden)
}
