// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cbs "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cbs/v20170312"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
)

func TestFetchCbsDisks(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/362/16315
	// (DescribeDisks) and the Disk data type
	// (https://www.tencentcloud.com/document/api/362/15669): an encrypted
	// system disk with a snapshot policy, and an unencrypted detached data
	// disk without one (AutoSnapshotPolicyIds null).
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeDisks", action)
		assert.Equal(t, true, params["ReturnBindAutoSnapshotPolicy"], "policy IDs are only returned when asked for")
		return `{"TotalCount":2,"DiskSet":[
			{"DiskId":"disk-example1","DiskName":"sys","DiskType":"CLOUD_PREMIUM","DiskUsage":"SYSTEM_DISK","DiskSize":50,
			 "DiskState":"ATTACHED","Encrypt":true,"Attached":true,"InstanceId":"ins-example1","DeleteWithInstance":true,"Portable":false,
			 "Placement":{"Zone":"ap-guangzhou-3","ProjectId":0},"AutoSnapshotPolicyIds":["asp-1"],"SnapshotCount":3,"CreateTime":"2024-03-01 18:00:00"},
			{"DiskId":"disk-data","DiskUsage":"DATA_DISK","DiskSize":200,"DiskState":"UNATTACHED","Encrypt":false,"Attached":false,
			 "Portable":true,"AutoSnapshotPolicyIds":null}],"RequestId":"r"}`
	})
	c, err := cbs.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	disks, err := fetchCbsDisks(c)
	require.NoError(t, err)
	require.Len(t, disks, 2)

	sys := cbsDiskArgs("ap-guangzhou", disks[0])
	assert.Equal(t, true, sys["encrypted"].Value)
	assert.Equal(t, true, sys["autoSnapshotEnabled"].Value)
	assert.Equal(t, "SYSTEM_DISK", sys["usage"].Value)
	assert.Equal(t, "ap-guangzhou-3", sys["zone"].Value)
	assert.Equal(t, int64(3), sys["snapshotCount"].Value)

	data := cbsDiskArgs("ap-guangzhou", disks[1])
	assert.Equal(t, false, data["encrypted"].Value)
	assert.Equal(t, false, data["autoSnapshotEnabled"].Value, "a null policy list is no policy")
	assert.Equal(t, false, data["attached"].Value)
	assert.Nil(t, data["deleteWithInstance"].Value, "an absent DeleteWithInstance is null, not false")
	assert.Equal(t, true, sys["deleteWithInstance"].Value)
	assert.Equal(t, "", data["zone"].Value, "no Placement is an empty zone")
}
