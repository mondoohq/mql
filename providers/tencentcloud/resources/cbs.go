// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	cbs "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cbs/v20170312"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

func cbsRoot(runtime *plugin.Runtime) (*mqlTencentcloudCbs, error) {
	res, err := CreateResource(runtime, "tencentcloud.cbs", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTencentcloudCbs), nil
}

type mqlTencentcloudCbsInternal struct {
	// disksByInstance groups the disk list by the instance a disk is
	// attached to.
	disksByInstance multiIndex[*mqlTencentcloudCbsDisk]
}

func (r *mqlTencentcloudCbs) id() (string, error) {
	return "tencentcloud.cbs", nil
}

func (r *mqlTencentcloudCbs) disks() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	return perRegion(r.MqlRuntime, "cbs:DescribeDisks", func(region string) ([]any, error) {
		client, err := conn.CBS(region)
		if err != nil {
			return nil, err
		}
		disks, err := fetchCbsDisks(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(disks))
		for _, d := range disks {
			res2, err := CreateResource(r.MqlRuntime, "tencentcloud.cbs.disk", cbsDiskArgs(region, d))
			if err != nil {
				return nil, err
			}
			disk := res2.(*mqlTencentcloudCbsDisk)
			disk.cacheInstanceID = strVal(d.InstanceId)
			if d.Encrypt != nil && *d.Encrypt {
				disk.cacheKmsKeyID = strVal(d.KmsKeyId)
			}
			res = append(res, disk)
		}
		return res, nil
	})
}

type mqlTencentcloudCbsDiskInternal struct {
	cacheInstanceID string
	cacheKmsKeyID   string
}

func cbsDiskArgs(region string, d *cbs.Disk) map[string]*llx.RawData {
	var zone string
	var projectID int64
	if d.Placement != nil {
		zone = strVal(d.Placement.Zone)
		projectID = u64Val(d.Placement.ProjectId)
	}
	return map[string]*llx.RawData{
		"__id":                llx.StringData("tencentcloud.cbs.disk/" + region + "/" + strVal(d.DiskId)),
		"diskId":              llx.StringDataPtr(d.DiskId),
		"name":                llx.StringDataPtr(d.DiskName),
		"region":              llx.StringData(region),
		"zone":                llx.StringData(zone),
		"projectId":           llx.IntData(projectID),
		"type":                llx.StringDataPtr(d.DiskType),
		"usage":               llx.StringDataPtr(d.DiskUsage),
		"sizeGb":              llx.IntData(u64Val(d.DiskSize)),
		"state":               llx.StringDataPtr(d.DiskState),
		"encrypted":           llx.BoolData(d.Encrypt != nil && *d.Encrypt),
		"attached":            llx.BoolData(d.Attached != nil && *d.Attached),
		"deleteWithInstance":  llx.BoolData(d.DeleteWithInstance != nil && *d.DeleteWithInstance),
		"portable":            llx.BoolData(d.Portable != nil && *d.Portable),
		"chargeType":          llx.StringDataPtr(d.DiskChargeType),
		"snapshotCount":       llx.IntDataPtr(d.SnapshotCount),
		"autoSnapshotEnabled": llx.BoolData(len(strSlice(d.AutoSnapshotPolicyIds)) > 0),
		"createdAt":           llx.TimeDataPtr(parseTencentTime(d.CreateTime)),
		"tags":                llx.MapData(tagMap(d.Tags, func(t *cbs.Tag) (*string, *string) { return t.Key, t.Value }), types.String),
	}
}

func (r *mqlTencentcloudCbsDisk) instance() (*mqlTencentcloudCvmInstance, error) {
	if r.cacheInstanceID == "" {
		r.Instance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	inst, err := instanceByID(r.MqlRuntime, r.cacheInstanceID)
	if err != nil {
		return nil, err
	}
	if inst == nil {
		r.Instance.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return inst, nil
}

// initTencentcloudCbsDisk resolves a disk by diskId through the cached disk
// list.
func initTencentcloudCbsDisk(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cbs.disk", args,
		func() ([]any, error) {
			root, err := cbsRoot(runtime)
			if err != nil {
				return nil, err
			}
			return listOf(root.GetDisks())
		},
		selector[*mqlTencentcloudCbsDisk]{"diskId", func(d *mqlTencentcloudCbsDisk) any { return d.DiskId.Data }},
	)
}

func (r *mqlTencentcloudCbsDisk) kmsKey() (*mqlTencentcloudKmsKey, error) {
	return kmsKeyField(r.MqlRuntime, r.cacheKmsKeyID, &r.KmsKey)
}
