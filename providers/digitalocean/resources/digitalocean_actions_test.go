// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestActionArgs(t *testing.T) {
	// Measured: Droplet create action, DigitalOcean API, 2026-12-10. Ids
	// replaced.
	raw := `{"id":1000000001,"status":"completed","type":"create","started_at":"2026-12-11T03:15:22Z","completed_at":"2026-12-11T03:15:46Z","resource_id":200000002,"resource_type":"droplet","region":{"slug":"nyc3"},"region_slug":"nyc3"}`
	var a godo.Action
	require.NoError(t, json.Unmarshal([]byte(raw), &a))

	args, err := actionArgs(&a)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.action/1000000001", args["__id"].Value)
	assert.Equal(t, int64(1000000001), args["id"].Value)
	assert.Equal(t, "create", args["type"].Value)
	assert.Equal(t, "completed", args["status"].Value)
	assertRawTime(t, "2026-12-11T03:15:22Z", args["startedAt"], "startedAt")
	assertRawTime(t, "2026-12-11T03:15:46Z", args["completedAt"], "completedAt")
	assert.Equal(t, "droplet", args["resourceType"].Value)
	assert.Equal(t, int64(200000002), args["resourceId"].Value)
	assert.Equal(t, "nyc3", args["region"].Value)

	// Synthetic: an account-level action still running, with the region only
	// embedded; no target showed this.
	a = godo.Action{}
	require.NoError(t, json.Unmarshal([]byte(`{"id":3,"status":"in-progress","type":"transfer","started_at":"2026-12-11T03:15:22Z","completed_at":null,"resource_type":"backend","region":{"slug":"fra1"}}`), &a))
	args, err = actionArgs(&a)
	require.NoError(t, err)
	assert.Nil(t, args["completedAt"].Value)
	assert.Nil(t, args["resourceId"].Value)
	assert.Equal(t, "fra1", args["region"].Value)
}
