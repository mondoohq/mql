// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/hetznercloud/hcloud-go/v2/hcloud/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodeStorageBox(t *testing.T, body string) *hcloud.StorageBox {
	t.Helper()
	var in schema.StorageBox
	require.NoError(t, json.Unmarshal([]byte(body), &in))
	return hcloud.StorageBoxFromSchema(in)
}

// Synthetic: snapshot plans in the API's storage box shape; the project has
// no Storage Box.
func TestStorageBoxSnapshotPlanArgs(t *testing.T) {
	t.Run("weekly plan", func(t *testing.T) {
		// The API counts days 1-7 from Monday; 1 must read Monday, not the
		// Go time.Weekday(1) it would be without the SDK's mapping.
		sb := decodeStorageBox(t, `{"id":3,"snapshot_plan":{"max_snapshots":7,"minute":30,"hour":2,"day_of_week":1,"day_of_month":null}}`)
		args := storageBoxSnapshotPlanArgs(sb.ID, sb.SnapshotPlan)
		require.NotNil(t, args)
		assert.Equal(t, "hetzner.storageBox/3/automaticSnapshotPlan", args["__id"].Value)
		assert.Equal(t, int64(7), args["maxSnapshots"].Value)
		assert.Equal(t, int64(2), args["hour"].Value)
		assert.Equal(t, int64(30), args["minute"].Value)
		assert.Equal(t, "Monday", args["dayOfWeek"].Value)
		assert.Nil(t, args["dayOfMonth"].Value)
	})

	t.Run("daily plan", func(t *testing.T) {
		sb := decodeStorageBox(t, `{"id":3,"snapshot_plan":{"max_snapshots":3,"minute":0,"hour":4,"day_of_week":null,"day_of_month":null}}`)
		args := storageBoxSnapshotPlanArgs(sb.ID, sb.SnapshotPlan)
		require.NotNil(t, args)
		assert.Nil(t, args["dayOfWeek"].Value)
		assert.Nil(t, args["dayOfMonth"].Value)
	})

	t.Run("monthly plan", func(t *testing.T) {
		sb := decodeStorageBox(t, `{"id":3,"snapshot_plan":{"max_snapshots":12,"minute":0,"hour":1,"day_of_week":null,"day_of_month":15}}`)
		assert.Equal(t, int64(15), storageBoxSnapshotPlanArgs(sb.ID, sb.SnapshotPlan)["dayOfMonth"].Value)
	})

	t.Run("no plan", func(t *testing.T) {
		sb := decodeStorageBox(t, `{"id":3,"snapshot_plan":null}`)
		assert.Nil(t, storageBoxSnapshotPlanArgs(sb.ID, sb.SnapshotPlan))
	})
}
