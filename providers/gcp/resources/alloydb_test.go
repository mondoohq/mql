// Copyright Mondoo, Inc. 2024, 2026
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
