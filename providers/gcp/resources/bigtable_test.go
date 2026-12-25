// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"cloud.google.com/go/bigtable"
	"cloud.google.com/go/bigtable/admin/apiv2/adminpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestBigtableCreateTimesFromInstances(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	got := bigtableCreateTimesFromInstances([]*adminpb.Instance{
		{Name: "projects/my-project/instances/new", CreateTime: timestamppb.New(created)},
		// Instances created before August 2021 report {seconds: 0, nanos: 1}.
		{Name: "projects/my-project/instances/old", CreateTime: &timestamppb.Timestamp{Seconds: 0, Nanos: 1}},
		{Name: "projects/my-project/instances/unset"},
	})
	assert.Equal(t, map[string]time.Time{"new": created}, got)
}

func TestBigtableAutomatedBackupPolicyDict(t *testing.T) {
	t.Run("no policy", func(t *testing.T) {
		assert.Nil(t, bigtableAutomatedBackupPolicyDict(nil))
	})

	// A disabled policy carries no durations; before the fix it rendered as a
	// dict of "<nil>" strings that read as a configured policy.
	t.Run("disabled", func(t *testing.T) {
		assert.Nil(t, bigtableAutomatedBackupPolicyDict(&bigtable.TableAutomatedBackupPolicy{Disabled: true}))
	})

	t.Run("configured", func(t *testing.T) {
		got := bigtableAutomatedBackupPolicyDict(&bigtable.TableAutomatedBackupPolicy{
			RetentionPeriod: 72 * time.Hour,
			Frequency:       24 * time.Hour,
			KeepHotDuration: 48 * time.Hour,
			Locations:       []string{"projects/p/locations/us-central1-a"},
		})
		assert.Equal(t, map[string]any{
			"retentionPeriod": "72h0m0s",
			"frequency":       "24h0m0s",
			"keepHotDuration": "48h0m0s",
			"locations":       []any{"projects/p/locations/us-central1-a"},
		}, got)
	})

	t.Run("unset durations are omitted", func(t *testing.T) {
		got := bigtableAutomatedBackupPolicyDict(&bigtable.TableAutomatedBackupPolicy{
			RetentionPeriod: 72 * time.Hour,
		})
		require.NotNil(t, got)
		assert.Equal(t, "72h0m0s", got["retentionPeriod"])
		assert.NotContains(t, got, "frequency")
		assert.NotContains(t, got, "keepHotDuration")
		for k, v := range got {
			assert.NotEqual(t, "<nil>", v, k)
		}
	})
}

func TestBigtableBackupPolicyArgs(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		args := bigtableBackupPolicyArgs(&bigtable.TableAutomatedBackupPolicy{
			RetentionPeriod: 72 * time.Hour,
			Frequency:       24 * time.Hour,
			KeepHotDuration: 36 * time.Hour,
			Locations:       []string{"projects/p/locations/us-east1-b"},
		})
		assert.Equal(t, int64(259200), args["retentionPeriodSeconds"].Value)
		assert.Equal(t, int64(86400), args["frequencySeconds"].Value)
		assert.Equal(t, int64(129600), args["keepHotDurationSeconds"].Value)
		assert.Equal(t, []any{"projects/p/locations/us-east1-b"}, args["locations"].Value)
		assert.Equal(t, false, args["disabled"].Value)
	})

	t.Run("disabled with no durations", func(t *testing.T) {
		args := bigtableBackupPolicyArgs(&bigtable.TableAutomatedBackupPolicy{Disabled: true})
		assert.Equal(t, true, args["disabled"].Value)
		assert.Nil(t, args["retentionPeriodSeconds"].Value)
		assert.Nil(t, args["frequencySeconds"].Value)
		assert.Nil(t, args["keepHotDurationSeconds"].Value)
		assert.Equal(t, []any{}, args["locations"].Value)
	})
}

func TestBigtableChangeStreamConfig(t *testing.T) {
	// An unset retention is a nil interface, which used to compare unequal to
	// 0 and report {retentionPeriod: "<nil>"} on every table.
	assert.Nil(t, bigtableChangeStreamConfig(nil))
	assert.Nil(t, bigtableChangeStreamConfig(time.Duration(0)))
	assert.Equal(t, map[string]any{"retentionPeriod": "24h0m0s"},
		bigtableChangeStreamConfig(24*time.Hour))
}

func TestDictDataOrNilReportsNullForNilMap(t *testing.T) {
	var none map[string]any
	assert.Nil(t, dictDataOrNil(none).Value,
		"a table with no backup policy must read null, not {}")
	assert.Equal(t, map[string]any{"k": "v"}, dictDataOrNil(map[string]any{"k": "v"}).Value)
}

func TestBigtableEditionToString(t *testing.T) {
	// Synthetic: every edition the SDK defines.
	assert.Equal(t, "ENTERPRISE", bigtableEditionToString(bigtable.Enterprise))
	assert.Equal(t, "ENTERPRISE_PLUS", bigtableEditionToString(bigtable.EnterprisePlus))
	assert.Equal(t, "EDITION_UNSPECIFIED", bigtableEditionToString(bigtable.EditionUnspecified))
}

func TestUnreadBigtableTable(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	rerr := classifyRefusal(status.Error(codes.PermissionDenied, "denied"), "bigtable.tables.get")

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	table, err := newUnreadBigtableTable(setupTestEnv(t).Runtime, testProjectId, "events", "clicks", rerr)
	require.NoError(t, err)
	assert.Equal(t, "clicks", table.Name.Data)
	assert.NoError(t, table.GetDeletionProtection().Error)
	assert.True(t, table.GetDeletionProtection().IsNull())
	assert.True(t, table.GetEffectiveAutomatedBackupPolicy().IsNull())

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	table, err = newUnreadBigtableTable(setupTestEnv(t).Runtime, testProjectId, "events", "clicks", rerr)
	require.NoError(t, err)
	assert.Equal(t, "clicks", table.Name.Data)
	assert.ErrorIs(t, table.GetDeletionProtection().Error, llx.ErrForbidden)
}
