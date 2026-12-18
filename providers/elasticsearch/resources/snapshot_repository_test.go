// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSnapshotRepositoryArgs(t *testing.T) {
	// Synthetic: GET /_snapshot with fs, s3 and azure repositories, settings
	// as the strings the cluster returns; no target showed this.
	var resp map[string]esSnapshotRepository
	require.NoError(t, json.Unmarshal([]byte(`{
		"local": {"type": "fs", "uuid": "u1", "settings": {"location": "/mnt/backups", "compress": "true", "readonly": "false"}},
		"cloud": {"type": "s3", "uuid": "u2", "settings": {"bucket": "snaps", "base_path": "prod", "client": "secondary", "server_side_encryption": "true", "storage_class": "standard_ia"}},
		"blob": {"type": "azure", "settings": {"container": "backups", "data_access_tier": "cool", "metadata_access_tier": "hot", "readonly": true}}
	}`), &resp))

	fs := snapshotRepositoryArgs("es", "local", resp["local"])
	assert.Equal(t, "es/snapshotrepository/local", fs["__id"].Value)
	assert.Equal(t, "fs", fs["type"].Value)
	assert.Equal(t, "u1", fs["uuid"].Value)
	assert.Equal(t, "/mnt/backups", fs["location"].Value)
	assert.Equal(t, true, fs["compress"].Value)
	assert.Equal(t, false, fs["readonly"].Value)
	assert.Nil(t, fs["bucket"].Value)
	assert.Nil(t, fs["serverSideEncryption"].Value)

	s3 := snapshotRepositoryArgs("es", "cloud", resp["cloud"])
	assert.Equal(t, "snaps", s3["bucket"].Value)
	assert.Equal(t, "prod", s3["basePath"].Value)
	assert.Equal(t, "secondary", s3["client"].Value)
	assert.Equal(t, true, s3["serverSideEncryption"].Value)
	assert.Equal(t, "standard_ia", s3["storageClass"].Value)
	assert.Nil(t, s3["readonly"].Value)
	assert.Nil(t, s3["location"].Value)

	az := snapshotRepositoryArgs("es", "blob", resp["blob"])
	assert.Equal(t, "backups", az["container"].Value)
	assert.Equal(t, "cool", az["dataAccessTier"].Value)
	assert.Equal(t, "hot", az["metadataAccessTier"].Value)
	assert.Equal(t, true, az["readonly"].Value)
	assert.Nil(t, az["uuid"].Value)
}

func TestSettingBool(t *testing.T) {
	// Synthetic: string, JSON boolean, unparsable and absent values; no target showed this.
	settings := map[string]any{"a": "true", "b": false, "c": "yes please", "d": 1}
	require.NotNil(t, settingBool(settings, "a"))
	assert.True(t, *settingBool(settings, "a"))
	require.NotNil(t, settingBool(settings, "b"))
	assert.False(t, *settingBool(settings, "b"))
	assert.Nil(t, settingBool(settings, "c"))
	assert.Nil(t, settingBool(settings, "d"))
	assert.Nil(t, settingBool(settings, "missing"))
	assert.Nil(t, settingBool(nil, "a"))
}
