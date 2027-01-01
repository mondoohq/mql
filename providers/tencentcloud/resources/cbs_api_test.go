// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"testing"
	"time"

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

func cbsClient(t *testing.T, api *fakeAPI) *cbs.Client {
	t.Helper()
	c, err := cbs.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	return c
}

func TestFetchCbsSnapshots(t *testing.T) {
	// Synthetic: Snapshot shape from the SDK model cbs/v20170312.Snapshot
	// (tencentcloud-sdk-go v1.3.239); no target showed this. A shared
	// snapshot of an encrypted data disk that a policy created and that
	// expires, and a permanent snapshot that reports a deadline anyway.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeSnapshots", action)
		return `{"TotalCount":2,"SnapshotSet":[null,
			{"SnapshotId":"snap-example1","SnapshotName":"nightly","SnapshotState":"NORMAL","SnapshotType":"PRIVATE_SNAPSHOT",
			 "Placement":{"Zone":"ap-guangzhou-3","ProjectId":7},"Encrypt":true,"DiskUsage":"DATA_DISK","DiskSize":200,
			 "DiskId":"disk-example1","IsPermanent":false,"IsLocked":false,"CopyFromRemote":false,"ShareReference":2,"ImageCount":1,
			 "Images":[null,{"ImageId":"img-example1","ImageName":"golden"},{"ImageId":"img-example1"},{"ImageName":"no id"}],
			 "CreateTime":"2024-03-01 18:00:00","LatestModifyTime":"2024-03-02 18:00:00","DeadlineTime":"2024-03-08 18:00:00",
			 "TimeStartShare":"2024-03-03 18:00:00","AutoSnapshotPolicyId":"asp-example1","Tags":[{"Key":"env","Value":"prod"}]},
			{"SnapshotId":"snap-example2","IsPermanent":true,"DeadlineTime":"2099-01-01 00:00:00","Encrypt":false}],"RequestId":"r"}`
	})
	snapshots, err := fetchCbsSnapshots(cbsClient(t, api))
	require.NoError(t, err)
	require.Len(t, snapshots, 2, "a null entry is dropped")

	args := cbsSnapshotArgs("ap-guangzhou", snapshots[0])
	assert.Equal(t, "tencentcloud.cbs.snapshot/ap-guangzhou/snap-example1", args["__id"].Value)
	assert.Equal(t, "snap-example1", args["snapshotId"].Value)
	assert.Equal(t, "nightly", args["name"].Value)
	assert.Equal(t, "ap-guangzhou", args["region"].Value)
	assert.Equal(t, "ap-guangzhou-3", args["zone"].Value)
	assert.Equal(t, int64(7), args["projectId"].Value)
	assert.Equal(t, "NORMAL", args["state"].Value)
	assert.Equal(t, "PRIVATE_SNAPSHOT", args["type"].Value)
	assert.Equal(t, true, args["encrypted"].Value)
	assert.Equal(t, "DATA_DISK", args["diskUsage"].Value)
	assert.Equal(t, int64(200), args["diskSizeGb"].Value)
	assert.Equal(t, false, args["permanent"].Value)
	assert.Equal(t, false, args["locked"].Value)
	assert.Equal(t, false, args["copiedFromRemote"].Value)
	assert.Equal(t, int64(2), args["shareCount"].Value)
	assert.Equal(t, int64(1), args["imageCount"].Value)
	assert.Equal(t, ptrTime(time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC)), args["createdAt"].Value)
	assert.Equal(t, ptrTime(time.Date(2024, 3, 2, 10, 0, 0, 0, time.UTC)), args["updatedAt"].Value)
	assert.Equal(t, ptrTime(time.Date(2024, 3, 8, 10, 0, 0, 0, time.UTC)), args["expiresAt"].Value)
	assert.Equal(t, ptrTime(time.Date(2024, 3, 3, 10, 0, 0, 0, time.UTC)), args["sharedAt"].Value)
	assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)
	assert.Equal(t, []string{"img-example1"}, cbsSnapshotImageIDs(snapshots[0].Images),
		"null entries, entries without an ID and repeats are dropped")

	permanent := cbsSnapshotArgs("ap-guangzhou", snapshots[1])
	assert.Equal(t, true, permanent["permanent"].Value)
	assert.Nil(t, permanent["expiresAt"].Value, "a permanent snapshot has no expiry, whatever the deadline says")
	assert.Equal(t, false, permanent["encrypted"].Value)
}

func TestFetchCbsSnapshotsPages(t *testing.T) {
	// Synthetic: 101 snapshots, one more than a page; no target showed
	// this. The second call must ask for the offset after the first page.
	const total = 101
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeSnapshots", action)
		offset, _ := params["Offset"].(float64)
		limit, _ := params["Limit"].(float64)
		items := []string{}
		for i := int(offset); i < total && i < int(offset+limit); i++ {
			items = append(items, fmt.Sprintf(`{"SnapshotId":"snap-%03d"}`, i))
		}
		return fmt.Sprintf(`{"TotalCount":%d,"SnapshotSet":[%s],"RequestId":"r"}`, total, strings.Join(items, ","))
	})
	snapshots, err := fetchCbsSnapshots(cbsClient(t, api))
	require.NoError(t, err)
	require.Len(t, snapshots, total)
	assert.Equal(t, "snap-100", *snapshots[100].SnapshotId)
	require.Len(t, api.calls, 2)
	assert.Equal(t, float64(100), api.calls[0].params["Limit"])
	assert.Equal(t, float64(100), api.calls[1].params["Offset"])
}

func TestFetchCbsSnapshotSharedAccounts(t *testing.T) {
	// Synthetic: SharePermission shape from the SDK model
	// cbs/v20170312.SharePermission; no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeSnapshotSharePermission", action)
		require.Equal(t, "snap-example1", params["SnapshotId"])
		return `{"SharePermissionSet":[null,{"AccountId":"100000000002","CreatedTime":"2024-03-03 18:00:00"},
			{"AccountId":""},{"AccountId":"100000000003"}],"RequestId":"r"}`
	})
	accounts, err := fetchCbsSnapshotSharedAccounts(cbsClient(t, api), "snap-example1")
	require.NoError(t, err)
	assert.Equal(t, []string{"100000000002", "100000000003"}, accounts)

	// Synthetic: a snapshot shared with nobody answers an empty set, which
	// is an empty list and not an error.
	none := newFakeAPI(t, func(string, map[string]any) string {
		return `{"SharePermissionSet":[],"RequestId":"r"}`
	})
	accounts, err = fetchCbsSnapshotSharedAccounts(cbsClient(t, none), "snap-example2")
	require.NoError(t, err)
	assert.Empty(t, accounts)
}

func TestFetchCbsSnapshotSharedAccountsRefused(t *testing.T) {
	// Synthetic: the error shape of a refused call; no target showed this.
	// A refusal is an error, not an empty list of accounts.
	api := newFakeAPI(t, func(string, map[string]any) string {
		return `{"Error":{"Code":"UnauthorizedOperation","Message":"not permitted"},"RequestId":"r"}`
	})
	_, err := fetchCbsSnapshotSharedAccounts(cbsClient(t, api), "snap-example1")
	require.Error(t, err)
	code, ok := sdkErrorCode(err)
	require.True(t, ok)
	assert.Equal(t, "UnauthorizedOperation", code)
}

func TestFetchCbsAutoSnapshotPolicies(t *testing.T) {
	// Synthetic: AutoSnapshotPolicy shape from the SDK model
	// cbs/v20170312.AutoSnapshotPolicy (tencentcloud-sdk-go v1.3.239); no
	// target showed this. A policy that runs twice on weekdays, keeps its
	// snapshots 7 days and copies them to another account.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeAutoSnapshotPolicies", action)
		assert.Equal(t, float64(0), params["Offset"])
		assert.Equal(t, float64(100), params["Limit"])
		return `{"TotalCount":1,"AutoSnapshotPolicySet":[null,
			{"AutoSnapshotPolicyId":"asp-example1","AutoSnapshotPolicyName":"weekdays","AutoSnapshotPolicyState":"NORMAL",
			 "IsActivated":true,"IsPermanent":false,"RetentionDays":7,"RetentionMonths":0,"RetentionAmount":0,
			 "Policy":[null,{"Hour":[2,14],"DayOfWeek":[1,2,3,4,5]}],
			 "NextTriggerTime":"2024-03-04 02:00:00","CreateTime":"2024-03-01 18:00:00",
			 "IsCopyToRemote":1,"CopyToAccountUin":"100000000002","CopyFromAccountUin":"",
			 "DiskIdSet":["disk-example1",null,"","disk-example2","disk-example1"],"InstanceIdSet":["ins-example1"],
			 "Tags":[{"Key":"env","Value":"prod"}]}],"RequestId":"r"}`
	})
	policies, err := fetchCbsAutoSnapshotPolicies(cbsClient(t, api))
	require.NoError(t, err)
	require.Len(t, policies, 1, "a null entry is dropped")

	args := cbsAutoSnapshotPolicyArgs("ap-guangzhou", policies[0])
	assert.Equal(t, "tencentcloud.cbs.autoSnapshotPolicy/ap-guangzhou/asp-example1", args["__id"].Value)
	assert.Equal(t, "asp-example1", args["autoSnapshotPolicyId"].Value)
	assert.Equal(t, "weekdays", args["name"].Value)
	assert.Equal(t, "ap-guangzhou", args["region"].Value)
	assert.Equal(t, "NORMAL", args["state"].Value)
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, false, args["permanent"].Value)
	assert.Equal(t, int64(7), args["retentionDays"].Value)
	assert.Nil(t, args["retentionMonths"].Value, "0 months is no retention in months")
	assert.Nil(t, args["retentionCount"].Value, "0 snapshots is no limit on the number kept")
	assert.Equal(t, []any{map[string]any{
		"hours":        []any{int64(2), int64(14)},
		"daysOfWeek":   []any{int64(1), int64(2), int64(3), int64(4), int64(5)},
		"daysOfMonth":  []any{},
		"intervalDays": nil,
	}}, args["schedule"].Value)
	assert.Equal(t, ptrTime(time.Date(2024, 3, 3, 18, 0, 0, 0, time.UTC)), args["nextTriggerAt"].Value)
	assert.Equal(t, ptrTime(time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC)), args["createdAt"].Value)
	assert.Equal(t, true, args["crossAccountCopyEnabled"].Value)
	assert.Equal(t, "100000000002", args["copyToAccountId"].Value)
	assert.Nil(t, args["copyFromAccountId"].Value, "an empty account ID is null")
	assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)
	assert.Equal(t, []string{"disk-example1", "disk-example2"}, strList(policies[0].DiskIdSet),
		"null and empty IDs and repeats are dropped")
	assert.Equal(t, []string{"ins-example1"}, strList(policies[0].InstanceIdSet))
}
