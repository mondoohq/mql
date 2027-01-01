// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	cbs "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cbs/v20170312"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
)

// fetchCbsDisks lists the disks of a region, asking for the scheduled
// snapshot policies bound to each.
func fetchCbsDisks(c *cbs.Client) ([]*cbs.Disk, error) {
	return pageAll(regionalPageSize, func(d *cbs.Disk) string { return strVal(d.DiskId) },
		func(page, size uint64) ([]*cbs.Disk, uint64, error) {
			req := cbs.NewDescribeDisksRequest()
			req.Offset, req.Limit = common.Uint64Ptr(offsetPage(page, size)), common.Uint64Ptr(size)
			req.ReturnBindAutoSnapshotPolicy = common.BoolPtr(true)
			resp, err := c.DescribeDisks(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.DiskSet), u64(resp.Response.TotalCount), nil
		})
}

// fetchCbsSnapshots lists the snapshots of a region.
func fetchCbsSnapshots(c *cbs.Client) ([]*cbs.Snapshot, error) {
	return pageAll(regionalPageSize, func(s *cbs.Snapshot) string { return strVal(s.SnapshotId) },
		func(page, size uint64) ([]*cbs.Snapshot, uint64, error) {
			req := cbs.NewDescribeSnapshotsRequest()
			req.Offset, req.Limit = common.Uint64Ptr(offsetPage(page, size)), common.Uint64Ptr(size)
			resp, err := c.DescribeSnapshots(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.SnapshotSet), u64(resp.Response.TotalCount), nil
		})
}

// fetchCbsSnapshotSharedAccounts returns the IDs of the accounts a snapshot
// is shared with.
func fetchCbsSnapshotSharedAccounts(c *cbs.Client, snapshotID string) ([]string, error) {
	req := cbs.NewDescribeSnapshotSharePermissionRequest()
	req.SnapshotId = common.StringPtr(snapshotID)
	resp, err := c.DescribeSnapshotSharePermission(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	res := []string{}
	for _, p := range resp.Response.SharePermissionSet {
		if p != nil && strVal(p.AccountId) != "" {
			res = append(res, *p.AccountId)
		}
	}
	return res, nil
}

// fetchCbsAutoSnapshotPolicies lists the scheduled snapshot policies of a
// region.
func fetchCbsAutoSnapshotPolicies(c *cbs.Client) ([]*cbs.AutoSnapshotPolicy, error) {
	return pageAll(regionalPageSize, func(p *cbs.AutoSnapshotPolicy) string { return strVal(p.AutoSnapshotPolicyId) },
		func(page, size uint64) ([]*cbs.AutoSnapshotPolicy, uint64, error) {
			req := cbs.NewDescribeAutoSnapshotPoliciesRequest()
			req.Offset, req.Limit = common.Uint64Ptr(offsetPage(page, size)), common.Uint64Ptr(size)
			resp, err := c.DescribeAutoSnapshotPolicies(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.AutoSnapshotPolicySet), u64(resp.Response.TotalCount), nil
		})
}
