// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/containerinstances"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOciEnvironmentVariableNames(t *testing.T) {
	t.Run("names are sorted and the values are left behind", func(t *testing.T) {
		// Synthetic: a container passing a credential as a plain environment
		// variable; no target showed this.
		names := ociEnvironmentVariableNames(map[string]string{
			"DB_PASSWORD": "hunter2-plaintext",
			"API_TOKEN":   "tok-0123456789",
			"LOG_LEVEL":   "debug",
		})

		assert.Equal(t, []any{"API_TOKEN", "DB_PASSWORD", "LOG_LEVEL"}, names)

		serialized, err := json.Marshal(names)
		require.NoError(t, err)
		assert.NotContains(t, string(serialized), "hunter2-plaintext")
		assert.NotContains(t, string(serialized), "tok-0123456789")
		assert.NotContains(t, string(serialized), "debug")
	})

	t.Run("a container without environment variables has an empty list", func(t *testing.T) {
		// Synthetic: the service omits environmentVariables; no target showed
		// this.
		assert.Equal(t, []any{}, ociEnvironmentVariableNames(nil))
	})
}

func TestOciContainerVolumeMounts(t *testing.T) {
	// Synthetic: a GetContainer response shaped after the API reference, with
	// one read-only mount and one that leaves every optional value unset; no
	// target showed this.
	var container containerinstances.Container
	require.NoError(t, json.Unmarshal([]byte(`{
		"volumeMounts": [
			{"mountPath": "/etc/app", "volumeName": "config", "subPath": "prod", "isReadOnly": true, "partition": 2},
			{"mountPath": "/scratch", "volumeName": "scratch"}
		]
	}`), &container))

	mounts := ociContainerVolumeMounts(container.VolumeMounts)
	require.Len(t, mounts, 2)

	assert.Equal(t, map[string]any{
		"mountPath":  "/etc/app",
		"volumeName": "config",
		"subPath":    "prod",
		"isReadOnly": true,
		"partition":  int64(2),
	}, mounts[0])

	t.Run("an unset isReadOnly is null, not false", func(t *testing.T) {
		writable := mounts[1].(map[string]any)
		assert.Equal(t, "/scratch", writable["mountPath"])
		assert.Equal(t, "scratch", writable["volumeName"])
		assert.Nil(t, writable["isReadOnly"])
		assert.Nil(t, writable["subPath"])
		assert.Nil(t, writable["partition"])
	})

	t.Run("a container without mounts has an empty list", func(t *testing.T) {
		// Synthetic: no volumeMounts in the response; no target showed this.
		assert.Equal(t, []any{}, ociContainerVolumeMounts(nil))
	})
}

func TestOciContainerVolumes(t *testing.T) {
	// Synthetic: a GetContainerInstance response shaped after the API
	// reference, decoded by the SDK so the volumes arrive as the concrete
	// types the service produces. "c2VjcmV0LXZhbHVl" is base64 for
	// "secret-value". The last volume has a type this SDK does not know. No
	// target showed this.
	var instance containerinstances.ContainerInstance
	require.NoError(t, json.Unmarshal([]byte(`{
		"volumes": [
			{"volumeType": "EMPTYDIR", "name": "scratch", "backingStore": "MEMORY"},
			{"volumeType": "CONFIGFILE", "name": "config", "configs": [
				{"fileName": "db.properties", "path": "conf", "data": "c2VjcmV0LXZhbHVl"}
			]},
			{"volumeType": "OCI_FSS_FILE_SYSTEM", "name": "shared",
			 "security": {"auth": "SYS", "isEncryptedInTransit": true}},
			{"volumeType": "OCI_FSS_FILE_SYSTEM", "name": "legacy"},
			{"volumeType": "SOMETHING_NEW", "name": "future"}
		]
	}`), &instance))
	require.Len(t, instance.Volumes, 5)

	volumes := ociContainerVolumes(instance.Volumes)
	require.Len(t, volumes, 4, "the volume of an unknown type is skipped")

	assert.Equal(t, map[string]any{
		"name":         "scratch",
		"type":         "EMPTYDIR",
		"backingStore": "MEMORY",
	}, volumes[0])

	assert.Equal(t, map[string]any{
		"name": "config",
		"type": "CONFIGFILE",
		"configFiles": []any{
			map[string]any{"fileName": "db.properties", "path": "conf"},
		},
	}, volumes[1])

	assert.Equal(t, map[string]any{
		"name":                 "shared",
		"type":                 "OCI_FSS_FILE_SYSTEM",
		"isEncryptedInTransit": true,
	}, volumes[2])

	t.Run("a file system volume without security settings reads null", func(t *testing.T) {
		legacy := volumes[3].(map[string]any)
		assert.Equal(t, "legacy", legacy["name"])
		assert.Nil(t, legacy["isEncryptedInTransit"])
	})

	t.Run("config file contents are not emitted", func(t *testing.T) {
		serialized, err := json.Marshal(volumes)
		require.NoError(t, err)
		assert.NotContains(t, string(serialized), "c2VjcmV0LXZhbHVl")
		assert.NotContains(t, string(serialized), "secret-value")
	})

	t.Run("an instance without volumes has an empty list", func(t *testing.T) {
		// Synthetic: no volumes in the response; no target showed this.
		assert.Equal(t, []any{}, ociContainerVolumes(nil))
	})
}
