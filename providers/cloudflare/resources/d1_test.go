// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: an EU-restricted database and one without a jurisdiction or a
// reported size; no target showed this. Field names follow cloudflare-go's
// DatabaseListResponse tags. num_tables is sent but not read, since the SDK
// deprecates it.
func TestD1Databases(t *testing.T) {
	env := setupTestEnv(t)
	acc := createTestAccount(t, env)
	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/d1/database", testAccountID), firstPageOnly(`{"success":true,"errors":[],"messages":[],"result":[
		{"uuid":"db-1","name":"prod","version":"production","jurisdiction":"eu","file_size":12288,"num_tables":3,"created_at":"2026-01-02T03:04:05Z"},
		{"uuid":"db-2","name":"scratch","version":"alpha","jurisdiction":null}
	]}`))

	result, err := acc.d1Databases()
	require.NoError(t, err)
	require.Len(t, result, 2)

	prod := result[0].(*mqlCloudflareD1Database)
	assert.Equal(t, "db-1", prod.Id.Data)
	assert.Equal(t, "prod", prod.Name.Data)
	assert.Equal(t, "production", prod.Version.Data)
	assert.Equal(t, "eu", prod.Jurisdiction.Data)
	assert.Equal(t, int64(12288), prod.FileSize.Data)
	assert.Equal(t, 2026, prod.CreatedAt.Data.Year())

	scratch := result[1].(*mqlCloudflareD1Database)
	assert.True(t, scratch.Jurisdiction.IsNull())
	assert.True(t, scratch.FileSize.IsNull())
	assert.True(t, scratch.CreatedAt.IsNull())
}
