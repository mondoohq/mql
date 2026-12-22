// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func strPtr(s string) *string { return &s }

// Synthetic: a group without count, network or volumes reads as zero values,
// and a privileged flag set as a string (a job registered as JSON) counts.
func TestDecodeTaskGroup(t *testing.T) {
	tg := DecodeTaskGroup(&api.TaskGroup{
		Name: strPtr("g"),
		Tasks: []*api.Task{
			nil,
			{Name: "a", Driver: "podman", Config: map[string]any{"privileged": "true", "cap_add": "SYS_ADMIN"}},
			{Name: "b", Driver: "exec", Config: map[string]any{"privileged": 1, "volumes": []any{"/a:/b", 7}}},
		},
		Volumes: map[string]*api.VolumeRequest{"x": nil, "logs": {Type: "host", Source: "node-logs"}},
	})
	assert.Equal(t, "g", tg.Name)
	assert.Equal(t, int64(0), tg.Count)
	assert.Equal(t, "", tg.NetworkMode)
	assert.Equal(t, []string{"node-logs"}, tg.HostVolumes)
	require.Len(t, tg.Volumes, 1)
	assert.Equal(t, "logs", tg.Volumes[0].(map[string]any)["name"], "a volume without a name keeps its key")
	assert.Len(t, tg.Volumes, 1)
	assert.Len(t, tg.Tasks, 2)

	assert.True(t, tg.Tasks[0].Privileged)
	assert.Equal(t, []string{"SYS_ADMIN"}, tg.Tasks[0].CapAdd)
	assert.False(t, tg.Tasks[1].Privileged, "only a boolean or a true string counts")
	assert.Equal(t, []string{"/a:/b"}, tg.Tasks[1].DriverVolumes)
	assert.Equal(t, []any{}, tg.Tasks[1].VolumeMounts)
}

func TestDecodeTaskGroupNetworkMode(t *testing.T) {
	tg := DecodeTaskGroup(&api.TaskGroup{
		Name:     strPtr("g"),
		Networks: []*api.NetworkResource{nil, {Mode: ""}, {Mode: "cni/mesh"}},
	})
	assert.Equal(t, "cni/mesh", tg.NetworkMode)
}

func TestConfigHelpers(t *testing.T) {
	cfg := map[string]any{"image": "redis:7", "port": 6379, "privileged": false}
	assert.Equal(t, "redis:7", configString(cfg, "image"))
	assert.Equal(t, "6379", configString(cfg, "port"))
	assert.Equal(t, "", configString(cfg, "missing"))
	assert.False(t, configBool(cfg, "privileged"))
	assert.False(t, configBool(nil, "privileged"))
	assert.Equal(t, []string{}, configStrings(cfg, "cap_add"))
	assert.Equal(t, "", deref(nil))
}
