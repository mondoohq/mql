// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"github.com/rs/zerolog/log"
	cvm "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cvm/v20170312"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

func cvmClient(runtime *plugin.Runtime, region string) (*cvm.Client, error) {
	return runtime.Connection.(*connection.TencentcloudConnection).CVM(region)
}

func cvmRoot(runtime *plugin.Runtime) (*mqlTencentcloudCvm, error) {
	res, err := CreateResource(runtime, "tencentcloud.cvm", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTencentcloudCvm), nil
}

type mqlTencentcloudCvmInternal struct {
	instanceIdx idIndex[*mqlTencentcloudCvmInstance]
	imageIdx    idIndex[*mqlTencentcloudCvmImage]
	// camRoleIdx indexes the CAM role list by role name, the key an
	// instance names its role by.
	camRoleIdx idIndex[*mqlTencentcloudCamRole]

	// launchImages holds, per region, the images the instances were launched
	// from that are not custom images (public and marketplace images), read
	// in batches. A nil entry is an image that no longer exists.
	launchImagesLock sync.Mutex
	launchImages     map[string]map[string]*mqlTencentcloudCvmImage
}

func (r *mqlTencentcloudCvm) id() (string, error) {
	return "tencentcloud.cvm", nil
}

func (r *mqlTencentcloudCvm) instances() ([]any, error) {
	return perRegion(r.MqlRuntime, "cvm:DescribeInstances", func(region string) ([]any, error) {
		client, err := cvmClient(r.MqlRuntime, region)
		if err != nil {
			return nil, err
		}
		instances, err := fetchCvmInstances(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(instances))
		for _, inst := range instances {
			mqlInst, err := newCvmInstance(r.MqlRuntime, region, inst)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlInst)
		}
		return res, nil
	})
}

type mqlTencentcloudCvmInstanceInternal struct {
	cacheImageID          string
	cacheVpcID            string
	cacheSubnetID         string
	cacheSecurityGroupIDs []string
	cacheCamRoleName      string
}

func cvmInstanceArgs(region string, inst *cvm.Instance) map[string]*llx.RawData {
	var zone string
	var projectID int64
	if inst.Placement != nil {
		zone = strVal(inst.Placement.Zone)
		if inst.Placement.ProjectId != nil {
			projectID = *inst.Placement.ProjectId
		}
	}
	var bandwidth int64
	var publicIPAssigned bool
	var chargeType string
	if ia := inst.InternetAccessible; ia != nil {
		if ia.InternetMaxBandwidthOut != nil {
			bandwidth = *ia.InternetMaxBandwidthOut
		}
		chargeType = strVal(ia.InternetChargeType)
		publicIPAssigned = ia.PublicIpAssigned != nil && *ia.PublicIpAssigned
	}
	publicIPs := strSlice(inst.PublicIpAddresses)
	if len(publicIPs) > 0 {
		// PublicIpAssigned reflects the launch request; an EIP bound later
		// also gives the instance a public address.
		publicIPAssigned = true
	}
	var keyIDs []any
	if inst.LoginSettings != nil {
		// Only the key pair IDs are read; the login password is never touched.
		keyIDs = strSlice(inst.LoginSettings.KeyIds)
	} else {
		keyIDs = []any{}
	}
	return map[string]*llx.RawData{
		"__id":                         llx.StringData("tencentcloud.cvm.instance/" + region + "/" + strVal(inst.InstanceId)),
		"instanceId":                   llx.StringDataPtr(inst.InstanceId),
		"name":                         llx.StringDataPtr(inst.InstanceName),
		"region":                       llx.StringData(region),
		"zone":                         llx.StringData(zone),
		"projectId":                    llx.IntData(projectID),
		"type":                         llx.StringDataPtr(inst.InstanceType),
		"cpu":                          llx.IntDataPtr(inst.CPU),
		"memoryGb":                     llx.IntDataPtr(inst.Memory),
		"state":                        llx.StringDataPtr(inst.InstanceState),
		"osName":                       llx.StringDataPtr(inst.OsName),
		"hostname":                     llx.StringDataPtr(inst.HostName),
		"chargeType":                   llx.StringDataPtr(inst.InstanceChargeType),
		"createdAt":                    llx.TimeDataPtr(parseTencentTime(inst.CreatedTime)),
		"expiresAt":                    llx.TimeDataPtr(parseTencentTime(inst.ExpiredTime)),
		"privateIpAddresses":           llx.ArrayData(strSlice(inst.PrivateIpAddresses), types.String),
		"publicIpAddresses":            llx.ArrayData(publicIPs, types.String),
		"ipv6Addresses":                llx.ArrayData(strSlice(inst.IPv6Addresses), types.String),
		"publicIpAssigned":             llx.BoolData(publicIPAssigned),
		"internetMaxBandwidthOut":      llx.IntData(bandwidth),
		"internetChargeType":           llx.StringData(chargeType),
		"keyIds":                       llx.ArrayData(keyIDs, types.String),
		"terminationProtectionEnabled": llx.BoolData(inst.DisableApiTermination != nil && *inst.DisableApiTermination),
		"tags":                         llx.MapData(tagMap(inst.Tags, func(t *cvm.Tag) (*string, *string) { return t.Key, t.Value }), types.String),
	}
}

func newCvmInstance(runtime *plugin.Runtime, region string, inst *cvm.Instance) (*mqlTencentcloudCvmInstance, error) {
	res, err := CreateResource(runtime, "tencentcloud.cvm.instance", cvmInstanceArgs(region, inst))
	if err != nil {
		return nil, err
	}
	mqlInst := res.(*mqlTencentcloudCvmInstance)
	mqlInst.cacheImageID = strVal(inst.ImageId)
	mqlInst.cacheCamRoleName = strVal(inst.CamRoleName)
	if v := inst.VirtualPrivateCloud; v != nil {
		mqlInst.cacheVpcID = strVal(v.VpcId)
		mqlInst.cacheSubnetID = strVal(v.SubnetId)
	}
	for _, sg := range inst.SecurityGroupIds {
		if sg != nil && *sg != "" {
			mqlInst.cacheSecurityGroupIDs = append(mqlInst.cacheSecurityGroupIDs, *sg)
		}
	}
	return mqlInst, nil
}

// instanceByID resolves an instance through the cached instance list.
func instanceByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudCvmInstance, error) {
	root, err := cvmRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.instanceIdx.get(root.GetInstances(), func(i *mqlTencentcloudCvmInstance) string { return i.InstanceId.Data })
	if err != nil {
		return nil, err
	}
	return idx[id], nil
}

func (r *mqlTencentcloudCvmInstance) image() (*mqlTencentcloudCvmImage, error) {
	if r.cacheImageID == "" {
		r.Image.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := cvmRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	// Custom images are in the cached list; public and marketplace images
	// are read in batches for all instances of the region.
	idx, err := root.imageIdx.get(root.GetImages(), func(i *mqlTencentcloudCvmImage) string { return i.ImageId.Data })
	if err != nil {
		log.Warn().Err(err).Str("image", r.cacheImageID).
			Msg("tencentcloud> cannot list custom images, reading the instance's image directly")
	} else if img, ok := idx[r.cacheImageID]; ok {
		return img, nil
	}
	img, err := root.launchImage(r.Region.Data, r.cacheImageID, idx)
	if err != nil {
		return nil, err
	}
	if img == nil {
		// The image was deleted after the instance was launched.
		r.Image.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return img, nil
}

// launchImage returns an image an instance was launched from that is not in
// the custom image list. The first call for a region reads every such image
// of the region's instances, a hundred per call.
func (r *mqlTencentcloudCvm) launchImage(region, imageID string, custom map[string]*mqlTencentcloudCvmImage) (*mqlTencentcloudCvmImage, error) {
	r.launchImagesLock.Lock()
	defer r.launchImagesLock.Unlock()
	known := r.launchImages[region]
	if img, ok := known[imageID]; ok {
		return img, nil
	}
	var used []regionImage
	if instances := r.GetInstances(); instances.Error == nil {
		for _, it := range instances.Data {
			inst := it.(*mqlTencentcloudCvmInstance)
			used = append(used, regionImage{inst.Region.Data, inst.cacheImageID})
		}
	}
	ids := imagesToRead(used, region, imageID, custom, known)
	client, err := cvmClient(r.MqlRuntime, region)
	if err != nil {
		return nil, err
	}
	images, err := fetchCvmImagesByID(client, ids)
	if err != nil {
		return nil, classifyError(err, "cvm:DescribeImages")
	}
	if r.launchImages == nil {
		r.launchImages = map[string]map[string]*mqlTencentcloudCvmImage{}
	}
	if known == nil {
		known = make(map[string]*mqlTencentcloudCvmImage, len(ids))
		r.launchImages[region] = known
	}
	for _, id := range ids {
		img, ok := images[id]
		if !ok {
			known[id] = nil
			continue
		}
		mqlImg, err := newCvmImage(r.MqlRuntime, region, img)
		if err != nil {
			return nil, err
		}
		known[id] = mqlImg
	}
	return known[imageID], nil
}

// regionImage is the image an instance in a region was launched from.
type regionImage struct {
	region  string
	imageID string
}

// imagesToRead returns the distinct image IDs of the region's instances that
// are neither custom images nor read already, with want always included.
func imagesToRead[T any](used []regionImage, region, want string, custom map[string]T, known map[string]*mqlTencentcloudCvmImage) []string {
	seen := map[string]bool{}
	res := []string{}
	add := func(id string) {
		if id == "" || seen[id] {
			return
		}
		if _, ok := custom[id]; ok {
			return
		}
		if _, ok := known[id]; ok {
			return
		}
		seen[id] = true
		res = append(res, id)
	}
	add(want)
	for _, u := range used {
		if u.region == region {
			add(u.imageID)
		}
	}
	return res
}

func (r *mqlTencentcloudCvmInstance) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudCvmInstance) subnet() (*mqlTencentcloudVpcSubnet, error) {
	s, err := subnetByID(r.MqlRuntime, r.cacheSubnetID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

func (r *mqlTencentcloudCvmInstance) securityGroups() ([]any, error) {
	return securityGroupsByID(r.MqlRuntime, r.cacheSecurityGroupIDs)
}

func (r *mqlTencentcloudCvmInstance) disks() ([]any, error) {
	root, err := cbsRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return root.disksByInstance.lookup(root.GetDisks(), func(d *mqlTencentcloudCbsDisk) []string {
		return []string{d.cacheInstanceID}
	}, r.InstanceId.Data)
}

func (r *mqlTencentcloudCvmInstance) camRole() (*mqlTencentcloudCamRole, error) {
	if r.cacheCamRoleName == "" {
		r.CamRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := cvmRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cam, err := camRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := root.camRoleIdx.get(cam.GetRoles(), func(role *mqlTencentcloudCamRole) string { return role.Name.Data })
	if err != nil {
		return nil, err
	}
	if role, ok := idx[r.cacheCamRoleName]; ok {
		return role, nil
	}
	log.Debug().Str("role", r.cacheCamRoleName).Msg("tencentcloud> instance role not found in the role list")
	r.CamRole.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlTencentcloudCvm) images() ([]any, error) {
	return perRegion(r.MqlRuntime, "cvm:DescribeImages", func(region string) ([]any, error) {
		client, err := cvmClient(r.MqlRuntime, region)
		if err != nil {
			return nil, err
		}
		images, err := fetchCvmCustomImages(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(images))
		for _, img := range images {
			mqlImg, err := newCvmImage(r.MqlRuntime, region, img)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlImg)
		}
		return res, nil
	})
}

func cvmImageArgs(region string, img *cvm.Image) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":              llx.StringData("tencentcloud.cvm.image/" + region + "/" + strVal(img.ImageId)),
		"imageId":           llx.StringDataPtr(img.ImageId),
		"name":              llx.StringDataPtr(img.ImageName),
		"description":       llx.StringDataPtr(img.ImageDescription),
		"type":              llx.StringDataPtr(img.ImageType),
		"region":            llx.StringData(region),
		"osName":            llx.StringDataPtr(img.OsName),
		"platform":          llx.StringDataPtr(img.Platform),
		"architecture":      llx.StringDataPtr(img.Architecture),
		"state":             llx.StringDataPtr(img.ImageState),
		"source":            llx.StringDataPtr(img.ImageSource),
		"sizeGb":            llx.IntDataPtr(img.ImageSize),
		"supportsCloudInit": llx.BoolData(img.IsSupportCloudinit != nil && *img.IsSupportCloudinit),
		"deprecated":        llx.BoolData(img.ImageDeprecated != nil && *img.ImageDeprecated),
		"createdAt":         llx.TimeDataPtr(parseTencentTime(img.CreatedTime)),
		"tags":              llx.MapData(tagMap(img.Tags, func(t *cvm.Tag) (*string, *string) { return t.Key, t.Value }), types.String),
	}
}

func newCvmImage(runtime *plugin.Runtime, region string, img *cvm.Image) (*mqlTencentcloudCvmImage, error) {
	res, err := CreateResource(runtime, "tencentcloud.cvm.image", cvmImageArgs(region, img))
	if err != nil {
		return nil, err
	}
	return res.(*mqlTencentcloudCvmImage), nil
}

func (r *mqlTencentcloudCvmImage) sharedWithAccounts() ([]any, error) {
	// Only the owner of a private image can share it.
	if r.Type.Data != "PRIVATE_IMAGE" {
		return []any{}, nil
	}
	client, err := cvmClient(r.MqlRuntime, r.Region.Data)
	if err != nil {
		return nil, err
	}
	accounts, err := fetchCvmImageSharedAccounts(client, r.ImageId.Data)
	if err != nil {
		return nil, classifyError(err, "cvm:DescribeImageSharePermission")
	}
	res := make([]any, 0, len(accounts))
	for _, a := range accounts {
		res = append(res, a)
	}
	return res, nil
}

// initTencentcloudCvmInstance resolves an instance by instanceId through the
// cached instance list.
func initTencentcloudCvmInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cvm.instance", args,
		func() ([]any, error) {
			root, err := cvmRoot(runtime)
			if err != nil {
				return nil, err
			}
			return listOf(root.GetInstances())
		},
		selector[*mqlTencentcloudCvmInstance]{"instanceId", func(i *mqlTencentcloudCvmInstance) any { return i.InstanceId.Data }},
	)
}

// initTencentcloudCvmImage resolves one of the account's custom images by
// imageId through the cached image list.
func initTencentcloudCvmImage(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cvm.image", args,
		func() ([]any, error) {
			root, err := cvmRoot(runtime)
			if err != nil {
				return nil, err
			}
			return listOf(root.GetImages())
		},
		selector[*mqlTencentcloudCvmImage]{"imageId", func(i *mqlTencentcloudCvmImage) any { return i.ImageId.Data }},
	)
}
