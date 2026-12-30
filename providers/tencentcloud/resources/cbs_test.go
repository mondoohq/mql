// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	cbs "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cbs/v20170312"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
)

func TestCbsSnapshotArgsAbsentValues(t *testing.T) {
	// Synthetic: a snapshot that reports only its ID; no target showed
	// this. What the API did not say is null, not a zero, a false or a
	// year-1 time.
	args := cbsSnapshotArgs("ap-guangzhou", &cbs.Snapshot{SnapshotId: strPtr("snap-bare")})
	assert.Equal(t, "tencentcloud.cbs.snapshot/ap-guangzhou/snap-bare", args["__id"].Value)
	for _, field := range []string{
		"name", "state", "type", "encrypted", "diskUsage", "diskSizeGb", "permanent", "locked", "copiedFromRemote",
		"shareCount", "imageCount", "createdAt", "updatedAt", "expiresAt", "sharedAt",
	} {
		assert.Nil(t, args[field].Value, field)
	}
	assert.Equal(t, "", args["zone"].Value, "no Placement is an empty zone")
	assert.Equal(t, map[string]any{}, args["tags"].Value)
	assert.Empty(t, cbsSnapshotImageIDs(nil))
}

func TestCbsSnapshotArgsExpiry(t *testing.T) {
	// Synthetic: the deadline shapes a snapshot can carry; no target showed
	// these.
	deadline := strPtr("2024-03-08 18:00:00")
	cases := []struct {
		name      string
		permanent *bool
		deadline  *string
		expires   bool
	}{
		{"not permanent with a deadline expires", common.BoolPtr(false), deadline, true},
		{"permanence not reported keeps the deadline", nil, deadline, true},
		{"permanent with a deadline does not expire", common.BoolPtr(true), deadline, false},
		{"permanent with an empty deadline", common.BoolPtr(true), strPtr(""), false},
		{"not permanent with an empty deadline", common.BoolPtr(false), strPtr(""), false},
		{"zero placeholder deadline", common.BoolPtr(false), strPtr("0000-00-00 00:00:00"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := cbsSnapshotArgs("ap-guangzhou", &cbs.Snapshot{IsPermanent: c.permanent, DeadlineTime: c.deadline})
			if c.expires {
				assert.NotNil(t, args["expiresAt"].Value)
			} else {
				assert.Nil(t, args["expiresAt"].Value)
			}
		})
	}
}

func TestCbsAutoSnapshotPolicyArgsRetention(t *testing.T) {
	// Synthetic: the retention shapes a policy can carry; no target showed
	// these.
	seven := int64(7)
	cases := []struct {
		name      string
		permanent *bool
		days      *uint64
		want      *int64
	}{
		{"days of a policy that is not permanent", common.BoolPtr(false), common.Uint64Ptr(7), &seven},
		{"permanence not reported keeps the days", nil, common.Uint64Ptr(7), &seven},
		{"a permanent policy has no days", common.BoolPtr(true), common.Uint64Ptr(7), nil},
		{"a permanent policy that reports 0", common.BoolPtr(true), common.Uint64Ptr(0), nil},
		{"0 days is not a retention", common.BoolPtr(false), common.Uint64Ptr(0), nil},
		{"days not reported", common.BoolPtr(false), nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := cbsAutoSnapshotPolicyArgs("ap-guangzhou", &cbs.AutoSnapshotPolicy{IsPermanent: c.permanent, RetentionDays: c.days})
			if c.want == nil {
				assert.Nil(t, args["retentionDays"].Value)
			} else {
				assert.Equal(t, *c.want, args["retentionDays"].Value)
			}
		})
	}
}

func TestCbsAutoSnapshotPolicyArgsAbsentValues(t *testing.T) {
	// Synthetic: a policy that reports only its ID, and one that says it
	// does not copy across accounts; no target showed these.
	args := cbsAutoSnapshotPolicyArgs("ap-guangzhou", &cbs.AutoSnapshotPolicy{AutoSnapshotPolicyId: strPtr("asp-bare")})
	for _, field := range []string{
		"name", "state", "enabled", "permanent", "retentionDays", "retentionMonths", "retentionCount",
		"nextTriggerAt", "createdAt", "crossAccountCopyEnabled", "copyToAccountId", "copyFromAccountId",
	} {
		assert.Nil(t, args[field].Value, field)
	}
	assert.Equal(t, []any{}, args["schedule"].Value)

	args = cbsAutoSnapshotPolicyArgs("ap-guangzhou", &cbs.AutoSnapshotPolicy{
		IsCopyToRemote:  common.Uint64Ptr(0),
		RetentionMonths: common.Uint64Ptr(3),
		RetentionAmount: common.Uint64Ptr(10),
	})
	assert.Equal(t, false, args["crossAccountCopyEnabled"].Value, "a reported 0 is false, not null")
	assert.Equal(t, int64(3), args["retentionMonths"].Value)
	assert.Equal(t, int64(10), args["retentionCount"].Value)
}

func TestCbsPolicySchedule(t *testing.T) {
	// Synthetic: Policy shapes from the SDK model cbs/v20170312.Policy; no
	// target showed these. One entry by day of the month, one by interval,
	// with null members in the lists.
	got := cbsPolicySchedule([]*cbs.Policy{
		nil,
		{Hour: []*uint64{common.Uint64Ptr(0), nil, common.Uint64Ptr(23)}, DayOfMonth: []*uint64{common.Uint64Ptr(1), common.Uint64Ptr(15)}},
		{Hour: []*uint64{common.Uint64Ptr(3)}, IntervalDays: common.Uint64Ptr(5)},
		{IntervalDays: common.Uint64Ptr(0)},
	})
	assert.Equal(t, []any{
		map[string]any{"hours": []any{int64(0), int64(23)}, "daysOfWeek": []any{}, "daysOfMonth": []any{int64(1), int64(15)}, "intervalDays": nil},
		map[string]any{"hours": []any{int64(3)}, "daysOfWeek": []any{}, "daysOfMonth": []any{}, "intervalDays": int64(5)},
		map[string]any{"hours": []any{}, "daysOfWeek": []any{}, "daysOfMonth": []any{}, "intervalDays": nil},
	}, got)
	assert.Equal(t, []any{}, cbsPolicySchedule(nil))
}

func TestPickByID(t *testing.T) {
	// Synthetic: a disk index with two disks; no target showed this. The
	// IDs a policy or a snapshot names resolve in their order, and an ID
	// the list does not hold (a deleted disk) is left out.
	first, second := &mqlTencentcloudCbsDisk{}, &mqlTencentcloudCbsDisk{}
	idx := map[string]*mqlTencentcloudCbsDisk{"disk-example1": first, "disk-example2": second}

	got := pickByID(idx, []string{"disk-example2", "disk-deleted", "disk-example1"})
	if assert.Len(t, got, 2) {
		assert.Same(t, second, got[0])
		assert.Same(t, first, got[1])
	}
	assert.Equal(t, []any{}, pickByID(idx, []string{"disk-deleted"}))
	assert.Equal(t, []any{}, pickByID(idx, nil))
}

func TestStrList(t *testing.T) {
	// Synthetic: the AutoSnapshotPolicyIds shapes of a disk; no target
	// showed these.
	assert.Equal(t, []string{"asp-example1", "asp-example2"},
		strList([]*string{strPtr("asp-example1"), nil, strPtr(""), strPtr("asp-example2"), strPtr("asp-example1")}))
	assert.Equal(t, []string{}, strList(nil), "a null policy list is no policy")
}
