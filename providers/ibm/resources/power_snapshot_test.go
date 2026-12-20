// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/IBM-Cloud/power-go-client/power/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a v2 snapshot list entry shaped after the SDK's SnapshotV2
// model; no live workspace was available.
const snapshotV2JSON = `{
  "snapshotID": "snap-1",
  "crn": "crn:v1:bluemix:public:power-iaas:wdc06:a/acc:ws-1:snapshot:snap-1",
  "name": "nightly",
  "type": "zonal",
  "status": "available",
  "percentComplete": 100,
  "creationDate": "2026-12-01T02:00:00.000Z",
  "completionDate": "2026-12-01T02:30:00.000Z",
  "pvmInstanceID": "pvm-1",
  "userTags": ["env:prod"],
  "remotePeerSnapshot": {
    "id": "snap-r",
    "crn": "crn:v1:bluemix:public:power-iaas:dal10:a/acc:ws-2:snapshot:snap-r",
    "name": "nightly-copy",
    "status": "available",
    "completionDate": "2026-12-01T03:00:00.000Z"
  }
}`

func TestPowerSnapshotArgs(t *testing.T) {
	var s models.SnapshotV2
	require.NoError(t, json.Unmarshal([]byte(snapshotV2JSON), &s))
	args := powerSnapshotArgs("ws-1", &s)

	assert.Equal(t, "ibm.power.snapshot/ws-1/snap-1", args["__id"].Value)
	assert.Equal(t, "snap-1", args["id"].Value)
	assert.Equal(t, "zonal", args["type"].Value)
	assert.Equal(t, int64(100), args["percentComplete"].Value)
	assert.Equal(t, []any{"env:prod"}, args["tags"].Value)
	assert.Equal(t, time.Date(2026, 12, 1, 2, 30, 0, 0, time.UTC), args["completedAt"].Value.(*time.Time).UTC())
	assert.Equal(t, "available", args["remoteCopyStatus"].Value)
	assert.Equal(t, time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC), args["remoteCopyCompletedAt"].Value.(*time.Time).UTC())
	// Absent dates are null, not year 1.
	assert.Nil(t, args["updatedAt"].Value)
	assert.Nil(t, args["zonalCompletedAt"].Value)
}

func TestPowerSnapshotArgsNoRemoteCopy(t *testing.T) {
	// Synthetic: an in-place snapshot, which has no remote peer.
	id, name, typ := "snap-2", "before-patch", "in-place"
	args := powerSnapshotArgs("ws-1", &models.SnapshotV2{SnapshotID: &id, Name: &name, Type: &typ})
	assert.Equal(t, "", args["remoteCopyStatus"].Value)
	assert.Nil(t, args["remoteCopyCompletedAt"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Equal(t, "", args["crn"].Value)
}

func TestCrnServiceInstance(t *testing.T) {
	assert.Equal(t, "ws-2", crnServiceInstance("crn:v1:bluemix:public:power-iaas:dal10:a/acc:ws-2:snapshot:snap-r"))
	assert.Equal(t, "", crnServiceInstance(""))
	assert.Equal(t, "", crnServiceInstance("crn:v1:bluemix:public:power-iaas"))
	assert.Equal(t, "", crnServiceInstance("urn:v1:bluemix:public:power-iaas:dal10:a/acc:ws-2:snapshot:snap-r"))
}

func TestPowerSnapshotSupport(t *testing.T) {
	// Synthetic: a datacenter that reports zonal but not regional snapshots.
	var dc models.Datacenter
	require.NoError(t, json.Unmarshal([]byte(`{
	  "capabilitiesDetails": {"zonalSnapshots": {"enabled": true, "storagePools": ["Tier1-Flash-1"]}}
	}`), &dc))
	zonal, regional := powerSnapshotSupport(&dc)
	require.NotNil(t, zonal)
	assert.True(t, *zonal)
	assert.Nil(t, regional)

	require.NoError(t, json.Unmarshal([]byte(`{
	  "capabilitiesDetails": {"regionalSnapshots": {"enabled": false, "regionalSites": []}}
	}`), &dc))
	_, regional = powerSnapshotSupport(&dc)
	require.NotNil(t, regional)
	assert.False(t, *regional)

	zonal, regional = powerSnapshotSupport(&models.Datacenter{})
	assert.Nil(t, zonal)
	assert.Nil(t, regional)
	zonal, regional = powerSnapshotSupport(nil)
	assert.Nil(t, zonal)
	assert.Nil(t, regional)
}

func TestNewPowerNetboot(t *testing.T) {
	// Synthetic: netBoot blocks shaped after the SDK's PVMInstance model.
	var p models.PVMInstance
	require.NoError(t, json.Unmarshal([]byte(`{"netBoot": {
	  "bootMode": "d", "operatingMode": "manual",
	  "iscsi": {"targetIPAddress": "10.0.0.9", "targetName": "iqn.2026-12.example:boot", "targetPort": "3260", "initiatorName": "iqn.2026-12.example:lpar1"}
	}}`), &p))
	n := newPowerNetboot(p.NetBoot)
	assert.Equal(t, "d", n.bootMode)
	assert.Equal(t, "manual", n.operatingMode)
	assert.Equal(t, "10.0.0.9", n.iscsiTargetIPAddress)
	assert.Equal(t, "iqn.2026-12.example:boot", n.iscsiTargetName)
	assert.Equal(t, "3260", n.iscsiTargetPort)
	assert.Equal(t, "iqn.2026-12.example:lpar1", n.iscsiInitiatorName)
	assert.Equal(t, "", n.nfsServerIPAddress)

	p = models.PVMInstance{}
	require.NoError(t, json.Unmarshal([]byte(`{"netBoot": {"bootMode": "d", "nfs": {"serverIPAddress": "10.0.0.7", "serverDirectory": "/export/aix"}}}`), &p))
	n = newPowerNetboot(p.NetBoot)
	assert.Equal(t, "10.0.0.7", n.nfsServerIPAddress)
	assert.Equal(t, "/export/aix", n.nfsServerDirectory)
	assert.Equal(t, "", n.iscsiTargetIPAddress)

	// No netboot block: every value is empty, which the fields report as null.
	assert.Equal(t, powerNetboot{}, newPowerNetboot(nil))
}
