// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"cloud.google.com/go/alloydb/apiv1/alloydbpb"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestAlloydbFlagBool(t *testing.T) {
	// Synthetic: PostgreSQL boolean spellings, an unset flag, and junk.
	flags := map[string]any{
		"alloydb_ai_nl.enabled":                        "on",
		"google_ml_integration.enable_model_support":   "OFF",
		"google_ml_integration.enable_ai_query_engine": "true",
		"weird":      "maybe",
		"notastring": 1,
	}
	v, ok := alloydbFlagBool(flags, "alloydb_ai_nl.enabled")
	assert.True(t, ok)
	assert.True(t, v)
	v, ok = alloydbFlagBool(flags, "google_ml_integration.enable_model_support")
	assert.True(t, ok)
	assert.False(t, v)
	v, ok = alloydbFlagBool(flags, "google_ml_integration.enable_ai_query_engine")
	assert.True(t, ok)
	assert.True(t, v)
	_, ok = alloydbFlagBool(flags, "missing")
	assert.False(t, ok)
	_, ok = alloydbFlagBool(flags, "weird")
	assert.False(t, ok)
	_, ok = alloydbFlagBool(flags, "notastring")
	assert.False(t, ok)
}

func TestAlloydbInstanceFlag(t *testing.T) {
	// Synthetic: an unset flag with no documented default reads null; with a
	// default it reads that default; a set flag reads its value.
	inst := &mqlGcpProjectAlloydbServiceInstance{
		DatabaseFlags: plugin.TValue[map[string]any]{Data: map[string]any{"alloydb_ai_nl.enabled": "on"}, State: plugin.StateIsSet},
	}

	var field plugin.TValue[bool]
	got, err := inst.instanceFlag(&field, "google_ml_integration.enable_model_support", nil)
	assert.NoError(t, err)
	assert.False(t, got)
	assert.True(t, field.State&plugin.StateIsNull != 0)

	field = plugin.TValue[bool]{}
	off := false
	got, err = inst.instanceFlag(&field, "google_ml_integration.enable_faster_embedding_generation", &off)
	assert.NoError(t, err)
	assert.False(t, got)
	assert.False(t, field.State&plugin.StateIsNull != 0)

	field = plugin.TValue[bool]{}
	got, err = inst.instanceFlag(&field, "alloydb_ai_nl.enabled", &off)
	assert.NoError(t, err)
	assert.True(t, got)
}

func TestAlloydbMigrationSource(t *testing.T) {
	// Synthetic: no migration, and a DMS migration.
	assert.Nil(t, alloydbMigrationSource(nil))
	assert.Equal(t, map[string]any{
		"hostPort": "10.0.0.5:5432", "referenceId": "projects/p/locations/us-central1/migrationJobs/j", "sourceType": "DMS",
	}, alloydbMigrationSource(&alloydbpb.MigrationSource{
		HostPort: "10.0.0.5:5432", ReferenceId: "projects/p/locations/us-central1/migrationJobs/j", SourceType: alloydbpb.MigrationSource_DMS,
	}))
	assert.Equal(t, "", alloydbMigrationSource(&alloydbpb.MigrationSource{})["sourceType"])
}

func TestAlloydbObservability(t *testing.T) {
	// Synthetic: nothing reported, configured-only values, and effective info
	// taking precedence over the configuration.
	assert.Nil(t, alloydbObservability(nil))
	assert.Nil(t, alloydbObservability(&alloydbpb.Instance{}))

	on := true
	n := int32(20)
	cfgOnly := alloydbObservability(&alloydbpb.Instance{
		ObservabilityConfig: &alloydbpb.Instance_ObservabilityInstanceConfig{Enabled: &on, QueryPlansPerMinute: &n},
	})
	assert.Equal(t, true, cfgOnly["enabled"])
	assert.Equal(t, int64(20), cfgOnly["queryPlansPerMinute"])
	assert.Nil(t, cfgOnly["trackWaitEvents"])

	off := false
	info := alloydbObservability(&alloydbpb.Instance{
		ObservabilityConfig:       &alloydbpb.Instance_ObservabilityInstanceConfig{Enabled: &off},
		ObservabilityInstanceInfo: &alloydbpb.Instance_ObservabilityInstanceInfo{Enabled: true, MaxQueryStringLength: 4096},
	})
	assert.Equal(t, true, info["enabled"])
	assert.Equal(t, int64(4096), info["maxQueryStringLength"])
}

func TestAlloydbRestoreSourcesStayInProject(t *testing.T) {
	// Synthetic: restore sources read from API data that name another project
	// resolve to null without any API call (the runtime is nil).
	c := &mqlGcpProjectAlloydbServiceCluster{
		ProjectId: plugin.TValue[string]{Data: "p1", State: plugin.StateIsSet},
	}
	c.cacheBackupSourceName = "projects/p2/locations/us-central1/backups/b1"
	c.cacheCloudSqlProject = "p2"
	c.cacheCloudSqlInstance = "db1"

	b, err := c.restoredFromBackup()
	assert.NoError(t, err)
	assert.Nil(t, b)
	assert.True(t, c.RestoredFromBackup.State&plugin.StateIsNull != 0)

	i, err := c.restoredFromCloudSqlInstance()
	assert.NoError(t, err)
	assert.Nil(t, i)
	assert.True(t, c.RestoredFromCloudSqlInstance.State&plugin.StateIsNull != 0)
}

func TestAlloydbClientConnectionFields(t *testing.T) {
	// Synthetic: an instance that reports no client connection settings; no
	// target showed this.
	assert.Nil(t, alloydbSslMode(nil))
	assert.Nil(t, alloydbConnectorsRequired(nil))

	// Synthetic: client connection settings without an SSL block, and with
	// the unspecified mode. Neither names a mode, so sslMode stays null while
	// the connector requirement is a reported false.
	for _, cfg := range []*alloydbpb.Instance_ClientConnectionConfig{
		{},
		{SslConfig: &alloydbpb.SslConfig{}},
	} {
		assert.Nil(t, alloydbSslMode(cfg))
		required := alloydbConnectorsRequired(cfg)
		if assert.NotNil(t, required) {
			assert.False(t, *required)
		}
	}

	// Synthetic: the two current SSL modes of the AlloyDB v1 API, written as
	// the API spells them.
	cfg := &alloydbpb.Instance_ClientConnectionConfig{
		RequireConnectors: true,
		SslConfig:         &alloydbpb.SslConfig{SslMode: alloydbpb.SslConfig_ENCRYPTED_ONLY},
	}
	if mode := alloydbSslMode(cfg); assert.NotNil(t, mode) {
		assert.Equal(t, "ENCRYPTED_ONLY", *mode)
	}
	if required := alloydbConnectorsRequired(cfg); assert.NotNil(t, required) {
		assert.True(t, *required)
	}
	cfg.SslConfig.SslMode = alloydbpb.SslConfig_ALLOW_UNENCRYPTED_AND_ENCRYPTED
	if mode := alloydbSslMode(cfg); assert.NotNil(t, mode) {
		assert.Equal(t, "ALLOW_UNENCRYPTED_AND_ENCRYPTED", *mode)
	}
}

func TestAlloydbNetworkFields(t *testing.T) {
	// Synthetic: an instance that reports no network settings reads null, not
	// an empty list or false; no target showed this.
	assert.Nil(t, alloydbOutboundPublicIpEnabled(nil))
	assert.Nil(t, alloydbAuthorizedExternalNetworks(nil).Value)

	// Synthetic: network settings without authorized networks read an empty
	// list and a reported false.
	empty := &alloydbpb.Instance_InstanceNetworkConfig{EnablePublicIp: true}
	assert.Equal(t, []any{}, alloydbAuthorizedExternalNetworks(empty).Value)
	if outbound := alloydbOutboundPublicIpEnabled(empty); assert.NotNil(t, outbound) {
		assert.False(t, *outbound)
	}

	// Synthetic: two authorized ranges (one nil entry is skipped) and outbound
	// public IP on.
	cfg := &alloydbpb.Instance_InstanceNetworkConfig{
		EnablePublicIp:         true,
		EnableOutboundPublicIp: true,
		AuthorizedExternalNetworks: []*alloydbpb.Instance_InstanceNetworkConfig_AuthorizedNetwork{
			{CidrRange: "203.0.113.0/24"},
			nil,
			{CidrRange: "0.0.0.0/0"},
		},
	}
	assert.Equal(t, []any{"203.0.113.0/24", "0.0.0.0/0"}, alloydbAuthorizedExternalNetworks(cfg).Value)
	if outbound := alloydbOutboundPublicIpEnabled(cfg); assert.NotNil(t, outbound) {
		assert.True(t, *outbound)
	}
}

func TestAlloydbAuthorizedNetworksOpen(t *testing.T) {
	// Synthetic: no target showed any of these.
	cases := []struct {
		name      string
		cidrs     []any
		wantOpen  bool
		wantKnown bool
	}{
		{"ipv4 any", []any{"0.0.0.0/0"}, true, true},
		{"ipv4 halves", []any{"0.0.0.0/1", "128.0.0.0/1"}, true, true},
		{"specific ranges", []any{"203.0.113.0/24", "198.51.100.7/32"}, false, true},
		{"no ranges", []any{}, false, true},
		// An open range decides the answer whatever else is in the list.
		{"open beside an unreadable entry", []any{"not-a-cidr", "0.0.0.0/0"}, true, true},
		// An entry that cannot be read must not let the list read as closed.
		{"unreadable entry", []any{"203.0.113.0/24", "not-a-cidr"}, false, false},
		{"bare address", []any{"203.0.113.9"}, false, false},
		{"not a string", []any{42}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			open, known := alloydbAuthorizedNetworksOpen(tc.cidrs)
			assert.Equal(t, tc.wantOpen, open)
			assert.Equal(t, tc.wantKnown, known)
		})
	}
}

func TestAlloydbInstanceInternetReachable(t *testing.T) {
	// Synthetic: no target showed any of these.
	instance := func(publicIp bool, cidrs []any) *mqlGcpProjectAlloydbServiceInstance {
		inst := &mqlGcpProjectAlloydbServiceInstance{
			EnablePublicIp: plugin.TValue[bool]{Data: publicIp, State: plugin.StateIsSet},
		}
		if cidrs == nil {
			inst.AuthorizedExternalNetworks = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		} else {
			inst.AuthorizedExternalNetworks = plugin.TValue[[]any]{Data: cidrs, State: plugin.StateIsSet}
		}
		return inst
	}
	cases := []struct {
		name          string
		publicIp      bool
		cidrs         []any
		wantOpen      bool
		wantOpenNull  bool
		wantReach     bool
		wantReachNull bool
	}{
		{"public ip, open network", true, []any{"0.0.0.0/0"}, true, false, true, false},
		{"public ip, narrow network", true, []any{"203.0.113.0/24"}, false, false, false, false},
		{"public ip, no networks", true, []any{}, false, false, false, false},
		// Without a public IP endpoint the authorized networks have nothing to open.
		{"no public ip, open network", false, []any{"0.0.0.0/0"}, true, false, false, false},
		{"no public ip, unreadable network", false, []any{"not-a-cidr"}, false, true, false, false},
		// Unknown must read null, never false.
		{"public ip, unreadable network", true, []any{"not-a-cidr"}, false, true, false, true},
		{"no network settings", false, nil, false, true, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inst := instance(tc.publicIp, tc.cidrs)
			open := inst.GetHasOpenAuthorizedNetworks()
			assert.NoError(t, open.Error)
			assert.Equal(t, tc.wantOpenNull, open.IsNull())
			assert.Equal(t, tc.wantOpen, open.Data)

			inst = instance(tc.publicIp, tc.cidrs)
			reach := inst.GetInternetReachable()
			assert.NoError(t, reach.Error)
			assert.Equal(t, tc.wantReachNull, reach.IsNull())
			assert.Equal(t, tc.wantReach, reach.Data)
		})
	}
}
