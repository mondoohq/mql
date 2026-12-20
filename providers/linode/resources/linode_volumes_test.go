// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVolumes(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/volumes": page(
			// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-volumes
			`{"created":"2018-01-01T00:01:01","encryption":"enabled","filesystem_path":"/dev/disk/by-id/scsi-0Linode_Volume_my-volume","hardware_type":"nvme","id":12345,"label":"my-volume","linode_id":5000,"linode_label":"linode123","region":"us-east","size":30,"status":"active","tags":["example tag"],"updated":"2018-01-01T00:01:01"}`,
			// Synthetic: a detached, unencrypted volume; no target showed this.
			`{"id":2,"label":"spare","linode_id":null,"region":"us-east","size":10,"status":"active","encryption":"disabled","hardware_type":"hdd"}`,
		),
		"/linode/instances": page(`{"id":5000,"label":"linode123","region":"us-east","type":"g6-standard-1","status":"running"}`),
	})
	list := r.GetVolumes()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	v := list.Data[0].(*mqlLinodeVolume)
	assert.Equal(t, true, v.Encrypted.Data)
	assert.Equal(t, "nvme", v.HardwareType.Data)
	assert.Equal(t, int64(30), v.SizeGb.Data)
	inst := v.GetInstance()
	require.NoError(t, inst.Error)
	require.NotNil(t, inst.Data)
	assert.Equal(t, int64(5000), inst.Data.Id.Data)

	spare := list.Data[1].(*mqlLinodeVolume)
	assert.Equal(t, false, spare.Encrypted.Data)
	assert.True(t, spare.GetInstance().IsNull(), "a detached volume has no instance")
	assert.True(t, spare.FilesystemPath.IsNull())
	assert.Equal(t, 1, calls.get("/linode/instances"))
}
