// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestItems(t *testing.T) {
	// Synthetic: fixtures in fakeAPI, from the Item model docs.
	root := newRoot(t, newTestRuntime(t, nil))
	list := root.GetItems()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)
	items := map[string]*mqlAkeylessItem{}
	for _, i := range list.Data {
		it := i.(*mqlAkeylessItem)
		items[it.Name.Data] = it
	}

	rs := items["/prod/db-rotated"]
	require.NotNil(t, rs)
	assert.Equal(t, int64(4002), rs.Id.Data)
	assert.Equal(t, "ROTATED_SECRET", rs.Type.Data)
	assert.Equal(t, "postgres", rs.SubType.Data)
	assert.Equal(t, "rotated db password", rs.Description.Data)
	assert.Equal(t, []any{"prod", "db"}, rs.Tags.Data)
	assert.True(t, rs.Enabled.Data)
	assert.False(t, rs.DeleteProtection.Data)
	assert.Equal(t, "dfc", rs.ProtectionKeyType.Data)
	assert.True(t, rs.AutoRotate.Data)
	assert.Equal(t, int64(30), rs.RotationIntervalDays.Data)
	assert.Equal(t, time.Date(2025, 5, 1, 0, 0, 0, 0, time.UTC), *rs.LastRotatedAt.Data)
	assert.Equal(t, "target", rs.RotatorType.Data)
	assert.Equal(t, "RotationSucceeded", rs.RotatorStatus.Data)
	assert.Equal(t, int64(5), rs.LastVersion.Data)
	// Synthetic: the zero deletion date means the item is not pending deletion.
	assert.True(t, rs.DeletionScheduledAt.State&plugin.StateIsNull != 0)

	key := rs.GetProtectionKey()
	require.NoError(t, key.Error)
	require.NotNil(t, key.Data)
	assert.Equal(t, "/keys/prod-dfc", key.Data.Name.Data)

	targets := rs.GetTargets()
	require.NoError(t, targets.Error)
	require.Len(t, targets.Data, 1)
	assert.Equal(t, "/targets/prod-db", targets.Data[0].(*mqlAkeylessTarget).Name.Data)

	gws := rs.GetGateways()
	require.NoError(t, gws.Error)
	require.Len(t, gws.Data, 1)

	// Synthetic: a key item has no rotation, no protection key and no targets.
	k := items["/keys/prod-dfc"]
	require.NotNil(t, k)
	assert.True(t, k.LastRotatedAt.State&plugin.StateIsNull != 0)
	assert.True(t, k.AutoRotate.State&plugin.StateIsNull != 0)
	assert.Equal(t, "", k.RotatorType.Data)
	pk := k.GetProtectionKey()
	require.NoError(t, pk.Error)
	assert.Nil(t, pk.Data)
	kt := k.GetTargets()
	require.NoError(t, kt.Error)
	assert.Empty(t, kt.Data)
}

func TestItemsForbidden(t *testing.T) {
	// Synthetic: an auth method refused the item list gets a Forbidden error,
	// not an empty list that would pass every check.
	root := newRoot(t, newTestRuntime(t, map[string]string{
		"list-items": `403 {"error": "permission denied"}`,
	}))
	list := root.GetItems()
	require.Error(t, list.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(list.Error))
}
