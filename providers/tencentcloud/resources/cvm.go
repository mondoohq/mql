// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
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

	keyPairIdx idIndex[*mqlTencentcloudCvmKeyPair]
	// instancesByKeyPair groups the instance list by the key pairs bound to
	// an instance.
	instancesByKeyPair multiIndex[*mqlTencentcloudCvmInstance]

	// userData holds, per region, which instances have user data set, read
	// in batches for all instances of the region. An instance the service
	// did not answer for has no entry.
	userDataLock sync.Mutex
	userData     map[string]regionUserData
}

// regionUserData is the answer of one region's user data read, or the error
// it failed with, kept so that every instance of the region does not repeat
// a refused call.
type regionUserData struct {
	present map[string]bool
	err     error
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
	cacheKeyIDs           []string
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
		"defaultLoginUser":             llx.StringDataPtr(inst.DefaultLoginUser),
		"defaultLoginPort":             llx.IntDataPtr(inst.DefaultLoginPort),
		"stopChargingMode":             llx.StringDataPtr(inst.StopChargingMode),
		"terminationProtectionEnabled": llx.BoolDataPtr(inst.DisableApiTermination),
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
	mqlInst.cacheKeyIDs = instanceKeyIDs(inst)
	return mqlInst, nil
}

// instanceKeyIDs returns the IDs of the key pairs bound to an instance. Only
// the key pair IDs are read; the login password is never touched.
func instanceKeyIDs(inst *cvm.Instance) []string {
	res := []string{}
	if inst.LoginSettings == nil {
		return res
	}
	for _, id := range inst.LoginSettings.KeyIds {
		if id != nil && *id != "" && !slices.Contains(res, *id) {
			res = append(res, *id)
		}
	}
	return res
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
	img, err := imageByID(r.MqlRuntime, r.Region.Data, r.cacheImageID)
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

// imageByID resolves the image instances of a region are launched from. It
// is nil for an image that no longer exists.
func imageByID(runtime *plugin.Runtime, region, imageID string) (*mqlTencentcloudCvmImage, error) {
	root, err := cvmRoot(runtime)
	if err != nil {
		return nil, err
	}
	// Custom images are in the cached list; public and marketplace images
	// are read in batches for all instances of the region.
	idx, err := root.imageIdx.get(root.GetImages(), func(i *mqlTencentcloudCvmImage) string { return i.ImageId.Data })
	if err != nil {
		log.Warn().Err(err).Str("image", imageID).
			Msg("tencentcloud> cannot list custom images, reading the image directly")
	} else if img, ok := idx[imageID]; ok {
		return img, nil
	}
	return root.launchImage(region, imageID, idx)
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
	role, err := camRoleByName(r.MqlRuntime, r.cacheCamRoleName)
	if err != nil {
		return nil, err
	}
	if role == nil {
		r.CamRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

// camRoleByName resolves the CAM role an instance carries through the cached
// role list. It is nil for no name and for a role the list does not hold.
func camRoleByName(runtime *plugin.Runtime, name string) (*mqlTencentcloudCamRole, error) {
	if name == "" {
		return nil, nil
	}
	root, err := cvmRoot(runtime)
	if err != nil {
		return nil, err
	}
	cam, err := camRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.camRoleIdx.get(cam.GetRoles(), func(role *mqlTencentcloudCamRole) string { return role.Name.Data })
	if err != nil {
		return nil, err
	}
	if role, ok := idx[name]; ok {
		return role, nil
	}
	log.Debug().Str("role", name).Msg("tencentcloud> instance role not found in the role list")
	return nil, nil
}

func (r *mqlTencentcloudCvmInstance) keyPairs() ([]any, error) {
	return keyPairsByID(r.MqlRuntime, r.cacheKeyIDs)
}

// keyPairsByID resolves key pair IDs through the cached key pair list. An ID
// the list does not hold is left out.
func keyPairsByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	root, err := cvmRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.keyPairIdx.get(root.GetKeyPairs(), func(k *mqlTencentcloudCvmKeyPair) string { return k.KeyId.Data })
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		if kp, ok := idx[id]; ok {
			res = append(res, kp)
			continue
		}
		log.Debug().Str("keyPair", id).Msg("tencentcloud> key pair not found in the key pair list")
	}
	return res, nil
}

func (r *mqlTencentcloudCvmInstance) hasUserData() (bool, error) {
	root, err := cvmRoot(r.MqlRuntime)
	if err != nil {
		return false, err
	}
	present, err := root.regionUserData(r.Region.Data)
	if err != nil {
		return false, err
	}
	has, ok := present[r.InstanceId.Data]
	if !ok {
		// The service gave no answer for this instance.
		r.HasUserData.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return has, nil
}

// regionUserData returns which instances of a region have user data set. The
// first call for a region reads all of the region's instances, a hundred per
// call.
func (r *mqlTencentcloudCvm) regionUserData(region string) (map[string]bool, error) {
	r.userDataLock.Lock()
	defer r.userDataLock.Unlock()
	if known, ok := r.userData[region]; ok {
		return known.present, known.err
	}
	instances := r.GetInstances()
	if instances.Error != nil {
		return nil, instances.Error
	}
	ids := []string{}
	for _, it := range instances.Data {
		inst := it.(*mqlTencentcloudCvmInstance)
		if inst.Region.Data == region && inst.InstanceId.Data != "" {
			ids = append(ids, inst.InstanceId.Data)
		}
	}
	var res regionUserData
	client, err := cvmClient(r.MqlRuntime, region)
	if err != nil {
		return nil, err
	}
	res.present, err = fetchCvmUserDataPresence(client, ids)
	if err != nil {
		res.present, res.err = nil, classifyError(err, "cvm:DescribeInstancesAttributes")
	}
	if r.userData == nil {
		r.userData = map[string]regionUserData{}
	}
	r.userData[region] = res
	return res.present, res.err
}

func (r *mqlTencentcloudCvm) keyPairs() ([]any, error) {
	keyPairs, err := perRegion(r.MqlRuntime, "cvm:DescribeKeyPairs", func(region string) ([]*cvm.KeyPair, error) {
		client, err := cvmClient(r.MqlRuntime, region)
		if err != nil {
			return nil, err
		}
		return fetchCvmKeyPairs(client)
	})
	if err != nil {
		return nil, err
	}
	keyPairs = uniqueKeyPairs(keyPairs)
	res := make([]any, 0, len(keyPairs))
	for _, kp := range keyPairs {
		mqlKp, err := CreateResource(r.MqlRuntime, "tencentcloud.cvm.keyPair", cvmKeyPairArgs(kp))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlKp)
	}
	return res, nil
}

// uniqueKeyPairs drops the repeats of a key pair that more than one region
// lists, keeping the first. A key pair ID names one key pair in every region.
func uniqueKeyPairs(keyPairs []*cvm.KeyPair) []*cvm.KeyPair {
	seen := map[string]bool{}
	res := make([]*cvm.KeyPair, 0, len(keyPairs))
	for _, kp := range keyPairs {
		id := strVal(kp.KeyId)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		res = append(res, kp)
	}
	return res
}

// cvmKeyPairArgs never reads the private key: the service does not store it,
// and the field is only set in the answer that creates a key pair.
func cvmKeyPairArgs(kp *cvm.KeyPair) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("tencentcloud.cvm.keyPair/" + strVal(kp.KeyId)),
		"keyId":       llx.StringDataPtr(kp.KeyId),
		"name":        llx.StringDataPtr(kp.KeyName),
		"description": llx.StringDataPtr(kp.Description),
		"projectId":   llx.IntDataPtr(kp.ProjectId),
		"publicKey":   llx.StringDataPtr(kp.PublicKey),
		"createdAt":   llx.TimeDataPtr(parseTencentTime(kp.CreatedTime)),
		"tags":        llx.MapData(tagMap(kp.Tags, func(t *cvm.Tag) (*string, *string) { return t.Key, t.Value }), types.String),
	}
}

func (r *mqlTencentcloudCvmKeyPair) instances() ([]any, error) {
	root, err := cvmRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return root.instancesByKeyPair.lookup(root.GetInstances(), func(i *mqlTencentcloudCvmInstance) []string {
		return i.cacheKeyIDs
	}, r.KeyId.Data)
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
		"supportsCloudInit": llx.BoolDataPtr(img.IsSupportCloudinit),
		"deprecated":        llx.BoolDataPtr(img.ImageDeprecated),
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

// initTencentcloudCvmKeyPair resolves a key pair by keyId through the cached
// key pair list.
func initTencentcloudCvmKeyPair(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cvm.keyPair", args,
		func() ([]any, error) {
			root, err := cvmRoot(runtime)
			if err != nil {
				return nil, err
			}
			return listOf(root.GetKeyPairs())
		},
		selector[*mqlTencentcloudCvmKeyPair]{"keyId", func(k *mqlTencentcloudCvmKeyPair) any { return k.KeyId.Data }},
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
