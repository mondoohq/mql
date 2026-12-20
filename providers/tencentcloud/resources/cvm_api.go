// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	cvm "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cvm/v20170312"
)

// regionalPageSize is the documented maximum Limit of the CVM, CBS, and VPC
// listings.
const regionalPageSize = 100

func i64(v *int64) uint64 {
	if v == nil || *v < 0 {
		return 0
	}
	return uint64(*v)
}

func fetchCvmInstances(c *cvm.Client) ([]*cvm.Instance, error) {
	return pageAll(regionalPageSize, func(i *cvm.Instance) string { return strVal(i.InstanceId) },
		func(page, size uint64) ([]*cvm.Instance, uint64, error) {
			req := cvm.NewDescribeInstancesRequest()
			req.Offset = common.Int64Ptr(int64(offsetPage(page, size)))
			req.Limit = common.Int64Ptr(int64(size))
			resp, err := c.DescribeInstances(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.InstanceSet), i64(resp.Response.TotalCount), nil
		})
}

// fetchCvmCustomImages lists the private images and the images shared with
// the account. Public and marketplace images are maintained by others and
// are not listed.
func fetchCvmCustomImages(c *cvm.Client) ([]*cvm.Image, error) {
	return pageAll(regionalPageSize, func(i *cvm.Image) string { return strVal(i.ImageId) },
		func(page, size uint64) ([]*cvm.Image, uint64, error) {
			req := cvm.NewDescribeImagesRequest()
			req.Filters = []*cvm.Filter{{
				Name:   common.StringPtr("image-type"),
				Values: common.StringPtrs([]string{"PRIVATE_IMAGE", "SHARED_IMAGE"}),
			}}
			req.Offset = common.Uint64Ptr(offsetPage(page, size))
			req.Limit = common.Uint64Ptr(size)
			resp, err := c.DescribeImages(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.ImageSet), i64(resp.Response.TotalCount), nil
		})
}

// cvmImageIDsPerCall is the most ImageIds DescribeImages takes per call.
const cvmImageIDsPerCall = 100

// fetchCvmImagesByID reads images of any type by ID, a hundred per call. An
// image that no longer exists is absent from the map.
func fetchCvmImagesByID(c *cvm.Client, imageIDs []string) (map[string]*cvm.Image, error) {
	res := make(map[string]*cvm.Image, len(imageIDs))
	for _, batch := range chunks(imageIDs, cvmImageIDsPerCall) {
		req := cvm.NewDescribeImagesRequest()
		req.ImageIds = common.StringPtrs(batch)
		// The default Limit of 20 would cut the answer short.
		req.Limit = common.Uint64Ptr(uint64(len(batch)))
		resp, err := c.DescribeImages(req)
		if err != nil {
			return nil, err
		}
		if resp.Response == nil {
			continue
		}
		for _, img := range resp.Response.ImageSet {
			if img != nil && strVal(img.ImageId) != "" {
				res[*img.ImageId] = img
			}
		}
	}
	return res, nil
}

func fetchCvmImageSharedAccounts(c *cvm.Client, imageID string) ([]string, error) {
	req := cvm.NewDescribeImageSharePermissionRequest()
	req.ImageId = common.StringPtr(imageID)
	resp, err := c.DescribeImageSharePermission(req)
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
