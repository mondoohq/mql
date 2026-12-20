// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTargets(t *testing.T) {
	// Synthetic: fixtures in fakeAPI, from the Target model docs.
	root := newRoot(t, newTestRuntime(t, nil))
	list := root.GetTargets()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)
	db := list.Data[0].(*mqlAkeylessTarget)
	link := list.Data[1].(*mqlAkeylessTarget)

	assert.Equal(t, "/targets/prod-db", db.Name.Data)
	assert.Equal(t, int64(3001), db.Id.Data)
	assert.Equal(t, "db", db.Type.Data)
	assert.Equal(t, "postgres", db.SubType.Data)
	assert.True(t, db.DeleteProtection.Data)
	assert.False(t, db.WithCustomerFragment.Data)
	assert.Equal(t, int64(3), db.LastVersion.Data)

	key := db.GetProtectionKey()
	require.NoError(t, key.Error)
	require.NotNil(t, key.Data)
	assert.Equal(t, "/keys/prod-dfc", key.Data.Name.Data)

	items := db.GetItems()
	require.NoError(t, items.Error)
	require.Len(t, items.Data, 1)
	assert.Equal(t, "/prod/db-rotated", items.Data[0].(*mqlAkeylessItem).Name.Data)

	parent := db.GetParentTarget()
	require.NoError(t, parent.Error)
	assert.Nil(t, parent.Data)

	// Synthetic: a linked target names its parent without the leading slash.
	parent = link.GetParentTarget()
	require.NoError(t, parent.Error)
	require.NotNil(t, parent.Data)
	assert.Equal(t, "/targets/prod-db", parent.Data.Name.Data)
}
