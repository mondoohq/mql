// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/databricks/databricks-sdk-go/service/workspacefilesv2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: objects shaped after the workspace files v2 ObjectInfo struct
// tags; no workspace was scanned.
func TestWorkspaceObjectFields(t *testing.T) {
	var resp workspacefilesv2.ListObjectsResponse
	require.NoError(t, json.Unmarshal([]byte(`{
		"objects": [
			{"object_id": 101, "object_type": "DIRECTORY", "path": "/Repos/team/app", "directory_info": {"is_git_folder": true},
			 "create_time": "2026-09-01T08:00:00Z", "update_time": "2026-09-02T08:00:00Z"},
			{"object_id": 102, "object_type": "NOTEBOOK", "path": "/Shared/etl"}
		]
	}`), &resp))
	require.Len(t, resp.Objects, 2)

	dir := plainValues(workspaceObjectFields(resp.Objects[0]))
	assert.Equal(t, "databricks.workspaceObject/101", dir["__id"])
	assert.Equal(t, int64(101), dir["id"])
	assert.Equal(t, "DIRECTORY", dir["objectType"])
	assert.Equal(t, "/Repos/team/app", dir["path"])
	assert.Equal(t, true, dir["isGitFolder"])
	created, ok := dir["createTime"].(*time.Time)
	require.True(t, ok)
	assert.True(t, created.Equal(time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)))
	updated, ok := dir["updateTime"].(*time.Time)
	require.True(t, ok)
	assert.True(t, updated.Equal(time.Date(2026, 9, 2, 8, 0, 0, 0, time.UTC)))

	nb := plainValues(workspaceObjectFields(resp.Objects[1]))
	assert.Equal(t, false, nb["isGitFolder"])
	assert.Nil(t, nb["createTime"])
	assert.NotEqual(t, dir["__id"], nb["__id"])
}
