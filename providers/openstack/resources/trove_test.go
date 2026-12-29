// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/db/v1/instances"
	"github.com/gophercloud/gophercloud/v2/pagination"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

func TestDatabaseInstanceAccessByID(t *testing.T) {
	// Synthetic: no Trove target was available. The shapes follow the instance
	// view in Trove's source (trove/instance/views.py), which reports the
	// stored `access` object as the user set it, an object with only a derived
	// `is_public` for an instance that has none stored, and an empty object
	// when it has neither. The instance without the key stands for Trove
	// before Victoria.
	raw := `{"instances": [
		{"id": "db-public", "name": "shop", "access": {"is_public": true, "allowed_cidrs": ["203.0.113.0/24", "198.51.100.7/32"]}},
		{"id": "db-private", "name": "ledger", "access": {"is_public": false, "allowed_cidrs": []}},
		{"id": "db-derived", "name": "cache", "access": {"is_public": true}},
		{"id": "db-empty", "name": "queue", "access": {}},
		{"id": "db-old", "name": "legacy"}
	]}`
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	page := instances.InstancePage{LinkedPageBase: pagination.LinkedPageBase{
		PageResult: pagination.PageResult{Result: gophercloud.Result{Body: body}},
	}}

	access, err := databaseInstanceAccessByID(page)
	require.NoError(t, err)
	require.Len(t, access, 5)

	t.Run("public flag and CIDR list", func(t *testing.T) {
		a := access["db-public"]
		require.NotNil(t, a.IsPublic)
		assert.True(t, *a.IsPublic)
		assert.Equal(t,
			llx.ArrayData([]any{"203.0.113.0/24", "198.51.100.7/32"}, types.String),
			a.allowedCidrsData())
	})

	t.Run("explicit false and empty list are not null", func(t *testing.T) {
		a := access["db-private"]
		require.NotNil(t, a.IsPublic)
		assert.False(t, *a.IsPublic)
		assert.Equal(t, llx.ArrayData([]any{}, types.String), a.allowedCidrsData())
	})

	t.Run("absent CIDR list is null", func(t *testing.T) {
		a := access["db-derived"]
		require.NotNil(t, a.IsPublic)
		assert.True(t, *a.IsPublic)
		assert.Same(t, llx.NilData, a.allowedCidrsData())
	})

	t.Run("empty access object is null", func(t *testing.T) {
		a := access["db-empty"]
		assert.Nil(t, a.IsPublic)
		assert.Same(t, llx.NilData, a.allowedCidrsData())
	})

	t.Run("absent access object is null", func(t *testing.T) {
		a, ok := access["db-old"]
		require.True(t, ok)
		assert.Nil(t, a.IsPublic)
		assert.Same(t, llx.NilData, a.allowedCidrsData())
	})
}
