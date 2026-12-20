// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	cvm "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cvm/v20170312"
)

func (f *fakeAPI) cvmClient(t *testing.T) *cvm.Client {
	t.Helper()
	c, err := cvm.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", f.profile())
	require.NoError(t, err)
	return c
}

func offsetParam(params map[string]any) int {
	v, _ := params["Offset"].(float64)
	return int(v)
}

// cvmInstanceJSON is one DescribeInstances record.
// Synthetic: from https://www.tencentcloud.com/document/api/213/33258
// (DescribeInstances, InstanceSet), with a key pair and a public address.
const cvmInstanceJSON = `{
	"Placement":{"Zone":"ap-guangzhou-3","ProjectId":0},
	"InstanceId":"ins-example1","InstanceType":"S5.MEDIUM4","CPU":2,"Memory":4,
	"InstanceName":"web-1","InstanceChargeType":"POSTPAID_BY_HOUR",
	"SystemDisk":{"DiskType":"CLOUD_PREMIUM","DiskId":"disk-system","DiskSize":50},
	"PrivateIpAddresses":["10.0.0.12"],"PublicIpAddresses":["203.0.113.10"],
	"InternetAccessible":{"InternetChargeType":"TRAFFIC_POSTPAID_BY_HOUR","InternetMaxBandwidthOut":5,"PublicIpAssigned":true},
	"VirtualPrivateCloud":{"VpcId":"vpc-example1","SubnetId":"subnet-example1","AsVpcGateway":false},
	"ImageId":"img-example1","OsName":"TencentOS Server 3.1","CreatedTime":"2024-03-01T10:00:00Z","ExpiredTime":null,
	"SecurityGroupIds":["sg-example1","sg-web"],
	"LoginSettings":{"KeyIds":["skey-example1"]},
	"InstanceState":"RUNNING","Tags":[{"Key":"env","Value":"prod"}],
	"CamRoleName":"cvm-reader","DisableApiTermination":false,"HostName":"web-1"
}`

func TestFetchCvmInstancesPaginates(t *testing.T) {
	// Synthetic: 2 instances over two pages of the documented maximum (100):
	// the fixture shrinks the pages by reporting TotalCount 2 with 1 per page.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeInstances", action)
		assert.EqualValues(t, regionalPageSize, params["Limit"])
		if offsetParam(params) == 0 {
			return `{"TotalCount":2,"InstanceSet":[` + cvmInstanceJSON + `],"RequestId":"r"}`
		}
		return `{"TotalCount":2,"InstanceSet":[{"InstanceId":"ins-second","InstanceState":"STOPPED"}],"RequestId":"r"}`
	})
	instances, err := fetchCvmInstances(api.cvmClient(t))
	require.NoError(t, err)
	require.Len(t, instances, 2)
	assert.Equal(t, 100, offsetParam(api.calls[1].params), "the second page starts after the first full page")

	args := cvmInstanceArgs("ap-guangzhou", instances[0])
	assert.Equal(t, "tencentcloud.cvm.instance/ap-guangzhou/ins-example1", args["__id"].Value)
	assert.Equal(t, "ap-guangzhou-3", args["zone"].Value)
	assert.Equal(t, int64(2), args["cpu"].Value)
	assert.Equal(t, []any{"203.0.113.10"}, args["publicIpAddresses"].Value)
	assert.Equal(t, true, args["publicIpAssigned"].Value)
	assert.Equal(t, int64(5), args["internetMaxBandwidthOut"].Value)
	assert.Equal(t, []any{"skey-example1"}, args["keyIds"].Value)
	assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)
	assert.Equal(t, time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC), *args["createdAt"].Value.(*time.Time))

	bare := cvmInstanceArgs("ap-guangzhou", instances[1])
	assert.Equal(t, false, bare["publicIpAssigned"].Value, "no InternetAccessible and no public address")
	assert.Equal(t, int64(0), bare["internetMaxBandwidthOut"].Value)
	assert.Equal(t, []any{}, bare["keyIds"].Value)
	assert.Nil(t, bare["createdAt"].Value)
}

func TestCvmInstanceArgsEipWithoutLaunchAddress(t *testing.T) {
	// Synthetic: an instance launched without a public address and given an
	// EIP later; PublicIpAssigned stays false while PublicIpAddresses is set.
	no := false
	inst := &cvm.Instance{
		InstanceId:         strPtr("ins-eip"),
		InternetAccessible: &cvm.InternetAccessible{PublicIpAssigned: &no},
		PublicIpAddresses:  []*string{strPtr("198.51.100.7")},
	}
	assert.Equal(t, true, cvmInstanceArgs("ap-guangzhou", inst)["publicIpAssigned"].Value)
}

func TestCvmArgsAbsentBoolsAreNull(t *testing.T) {
	// Synthetic: the SDK models these flags as *bool; an answer that omits
	// them must read as null, not as a measured false. No target showed this.
	inst := cvmInstanceArgs("ap-guangzhou", &cvm.Instance{InstanceId: strPtr("ins-nobool")})
	assert.Nil(t, inst["terminationProtectionEnabled"].Value)
	img := cvmImageArgs("ap-guangzhou", &cvm.Image{ImageId: strPtr("img-nobool")})
	assert.Nil(t, img["supportsCloudInit"].Value)
	assert.Nil(t, img["deprecated"].Value)

	on := true
	inst = cvmInstanceArgs("ap-guangzhou", &cvm.Instance{InstanceId: strPtr("ins-on"), DisableApiTermination: &on})
	assert.Equal(t, true, inst["terminationProtectionEnabled"].Value)
}

func TestCvmInstanceArgsNeverReadsPassword(t *testing.T) {
	// Synthetic: an instance whose login settings carry a password; no target showed this.
	inst := &cvm.Instance{
		InstanceId:    strPtr("ins-pw"),
		LoginSettings: &cvm.LoginSettings{Password: strPtr("hunter2-must-not-appear")},
	}
	for name, v := range cvmInstanceArgs("ap-guangzhou", inst) {
		assert.NotContains(t, v.String(), "hunter2", "field %s carries the login password", name)
	}
}

func TestFetchCvmCustomImages(t *testing.T) {
	// Synthetic: Image shape from the SDK model cvm/v20170312.Image
	// (tencentcloud-sdk-go v1.3.230), which mirrors the DescribeImages answer.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeImages", action)
		filters := params["Filters"].([]any)
		f := filters[0].(map[string]any)
		assert.Equal(t, "image-type", f["Name"])
		assert.Equal(t, []any{"PRIVATE_IMAGE", "SHARED_IMAGE"}, f["Values"], "public images are not listed")
		return `{"TotalCount":1,"ImageSet":[{"ImageId":"img-private1","ImageName":"golden","ImageType":"PRIVATE_IMAGE",
			"OsName":"Ubuntu 22.04","Platform":"Ubuntu","Architecture":"x86_64","ImageState":"NORMAL","ImageSource":"CREATE_IMAGE",
			"ImageSize":50,"IsSupportCloudinit":true,"ImageDeprecated":false,"CreatedTime":"2024-01-01T00:00:00Z"}],"RequestId":"r"}`
	})
	images, err := fetchCvmCustomImages(api.cvmClient(t))
	require.NoError(t, err)
	require.Len(t, images, 1)
	args := cvmImageArgs("ap-guangzhou", images[0])
	assert.Equal(t, "PRIVATE_IMAGE", args["type"].Value)
	assert.Equal(t, true, args["supportsCloudInit"].Value)
	assert.Equal(t, int64(50), args["sizeGb"].Value)
}

func TestFetchCvmImagesByID(t *testing.T) {
	// Synthetic: a public image and an image deleted since launch; no target showed this.
	var limits []float64
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		limits = append(limits, params["Limit"].(float64))
		return `{"TotalCount":1,"ImageSet":[{"ImageId":"img-example1","ImageType":"PUBLIC_IMAGE"}],"RequestId":"r"}`
	})
	images, err := fetchCvmImagesByID(api.cvmClient(t), []string{"img-example1", "img-gone"})
	require.NoError(t, err)
	require.Contains(t, images, "img-example1")
	assert.Equal(t, "PUBLIC_IMAGE", strVal(images["img-example1"].ImageType))
	assert.NotContains(t, images, "img-gone", "a deleted image is absent, not an error")
	assert.Equal(t, []float64{2}, limits, "Limit covers the batch, not the default 20")
}

func TestFetchCvmImagesByIDBatchesByHundred(t *testing.T) {
	// Synthetic: DescribeImages takes at most 100 ImageIds per call.
	var sizes []int
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		sizes = append(sizes, len(params["ImageIds"].([]any)))
		return `{"TotalCount":0,"ImageSet":[],"RequestId":"r"}`
	})
	ids := make([]string, 150)
	for i := range ids {
		ids[i] = fmt.Sprintf("img-%d", i)
	}
	_, err := fetchCvmImagesByID(api.cvmClient(t), ids)
	require.NoError(t, err)
	assert.Equal(t, []int{100, 50}, sizes)
}

func TestImagesToRead(t *testing.T) {
	// Synthetic: instances in two regions, a custom image, an image already
	// read, and a shared public image.
	used := []regionImage{
		{"ap-guangzhou", "img-public"},
		{"ap-guangzhou", "img-custom"},
		{"ap-guangzhou", "img-public"},
		{"ap-guangzhou", "img-read"},
		{"ap-guangzhou", ""},
		{"ap-shanghai", "img-other-region"},
	}
	custom := map[string]bool{"img-custom": true}
	known := map[string]*mqlTencentcloudCvmImage{"img-read": nil}
	assert.Equal(t, []string{"img-want", "img-public"}, imagesToRead(used, "ap-guangzhou", "img-want", custom, known))
	assert.Equal(t, []string{"img-other-region"}, imagesToRead(used, "ap-shanghai", "img-other-region", custom, known))
}

func TestFetchCvmImageSharedAccounts(t *testing.T) {
	// Synthetic: SharePermission shape from the SDK model
	// cvm/v20170312.SharePermission (tencentcloud-sdk-go v1.3.230).
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeImageSharePermission", action)
		return `{"SharePermissionSet":[{"CreatedTime":"2024-01-01T00:00:00Z","AccountId":"100000000099"},{"AccountId":""}],"RequestId":"r"}`
	})
	accounts, err := fetchCvmImageSharedAccounts(api.cvmClient(t), "img-private1")
	require.NoError(t, err)
	assert.Equal(t, []string{"100000000099"}, accounts)
}
