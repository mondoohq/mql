// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	cs "github.com/codesphere-cloud/cs-go/api/openapi_client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: managed services shaped per the API schema, decoded by the
// vendor client; no live Codesphere account was available.
func TestManagedServiceArgs(t *testing.T) {
	var list []cs.ManagedServicesList200ResponseInner
	require.NoError(t, json.Unmarshal([]byte(`[
		{"id": "6f1c", "name": "orders-db",
		 "provider": {"name": "postgres", "version": "v1", "schemaVersion": "v1"},
		 "backups": {"enabled": true, "deleteRetentionDays": 7, "intervalH": 24, "entries": [], "config": {}},
		 "pause": false, "plan": {"id": 3, "parameters": {"storage": 10}},
		 "createdAt": "2026-02-03T04:05:06Z",
		 "config": {"password": "hunter2"},
		 "status": {"state": "synchronized"},
		 "version": "16.4"},
		{"id": "7a2d", "name": "cache",
		 "provider": {"name": "redis", "version": "v2", "schemaVersion": "v1"},
		 "backups": {"enabled": false, "entries": []},
		 "pause": true, "plan": {"id": 1, "parameters": {}},
		 "createdAt": "2026-02-03T04:05:06Z",
		 "config": {},
		 "status": {"state": "creating"}}
	]`), &list))

	db := managedServiceArgs(&list[0])
	assert.Equal(t, "6f1c", db["__id"].Value)
	assert.Equal(t, "postgres", db["providerName"].Value)
	assert.Equal(t, "v1", db["providerVersion"].Value)
	assert.Equal(t, "16.4", db["version"].Value)
	assert.Equal(t, "synchronized", db["state"].Value)
	assert.Equal(t, false, db["paused"].Value)
	assert.Equal(t, true, db["backupsEnabled"].Value)
	assert.Equal(t, int64(7), db["backupRetentionDays"].Value)
	assert.Equal(t, int64(24), db["backupIntervalHours"].Value)
	for k, v := range db {
		assert.NotEqual(t, "hunter2", v.Value, "config leaked into %s", k)
	}

	cache := managedServiceArgs(&list[1])
	assert.Equal(t, "creating", cache["state"].Value)
	assert.Equal(t, true, cache["paused"].Value)
	assert.Equal(t, false, cache["backupsEnabled"].Value)
	assert.Nil(t, cache["backupRetentionDays"].Value, "unreported retention is null, not 0")
	assert.Nil(t, cache["backupIntervalHours"].Value)
	assert.Nil(t, cache["version"].Value)
}
