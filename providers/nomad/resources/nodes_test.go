// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from nodes.json and node-f7476465-....json.
func TestNodes(t *testing.T) {
	f := newFakeNomad(t)
	root := testRoot(t, f)
	nodes := root.GetNodes()
	require.NoError(t, nodes.Error)
	require.Len(t, nodes.Data, 2)

	n1 := nodes.Data[0].(*mqlNomadNode)
	assert.Equal(t, "client-1", n1.Name.Data)
	assert.Equal(t, "ready", n1.Status.Data)
	assert.Equal(t, "eligible", n1.SchedulingEligibility.Data)
	assert.Equal(t, "1.11.0", n1.Version.Data)
	assert.Equal(t, []any{"docker", "exec"}, n1.DetectedDrivers.Data, "raw_exec is listed but not detected")
	assert.Len(t, n1.Drivers.Data, 3)
	assert.True(t, n1.GetTlsEnabled().Data)
	assert.Equal(t, []any{
		map[string]any{"name": "scratch", "path": "/srv/scratch", "readOnly": false},
		map[string]any{"name": "tls-certs", "path": "/etc/ssl/web", "readOnly": true},
	}, n1.GetHostVolumes().Data)
	assert.Equal(t, map[string]any{"rack": "r1"}, n1.GetMeta().Data)
	assert.Equal(t, "linux", n1.GetAttributes().Data["kernel.name"])
	assert.Equal(t, 1, f.hitCount("/v1/node/f7476465-4d6e-c0de-26d0-e383c49be941"))
	pool := n1.GetNodePool()
	require.NoError(t, pool.Error)
	assert.Equal(t, "prod", pool.Data.Name.Data)

	n2 := nodes.Data[1].(*mqlNomadNode)
	assert.Equal(t, []any{"raw_exec"}, n2.DetectedDrivers.Data)
	assert.True(t, n2.Drain.Data)
	assert.Equal(t, "down", n2.Status.Data)
}

func TestDecodeDrivers(t *testing.T) {
	list, detected := DecodeDrivers(map[string]*api.DriverInfo{
		"raw_exec": {Detected: false, HealthDescription: "disabled"},
		"docker":   {Detected: true, Healthy: false, HealthDescription: "Failed to connect to docker daemon"},
		"broken":   nil,
	})
	assert.Equal(t, []string{"docker"}, detected)
	assert.Equal(t, []any{
		map[string]any{"name": "docker", "detected": true, "healthy": false, "healthDescription": "Failed to connect to docker daemon"},
		map[string]any{"name": "raw_exec", "detected": false, "healthy": false, "healthDescription": "disabled"},
	}, list)

	list, detected = DecodeDrivers(nil)
	assert.Equal(t, []any{}, list)
	assert.Equal(t, []string{}, detected)
}
