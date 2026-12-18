// Copyright Mondoo, Inc. 2024, 2026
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
