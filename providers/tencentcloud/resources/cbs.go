// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"time"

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

	diskIdx               idIndex[*mqlTencentcloudCbsDisk]
	autoSnapshotPolicyIdx idIndex[*mqlTencentcloudCbsAutoSnapshotPolicy]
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
			disk.cacheAutoSnapshotPolicyIDs = strList(d.AutoSnapshotPolicyIds)
			res = append(res, disk)
		}
		return res, nil
	})
}

type mqlTencentcloudCbsDiskInternal struct {
	cacheInstanceID string
	cacheKmsKeyID   string
	// cacheAutoSnapshotPolicyIDs holds the IDs of the scheduled snapshot
	// policies the disk listing reports as bound to the disk.
	cacheAutoSnapshotPolicyIDs []string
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
		"encrypted":           llx.BoolDataPtr(d.Encrypt),
		"attached":            llx.BoolDataPtr(d.Attached),
		"deleteWithInstance":  llx.BoolDataPtr(d.DeleteWithInstance),
		"portable":            llx.BoolDataPtr(d.Portable),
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

func (r *mqlTencentcloudCbsDisk) autoSnapshotPolicies() ([]any, error) {
	return autoSnapshotPoliciesByID(r.MqlRuntime, r.cacheAutoSnapshotPolicyIDs)
}

// strList returns the non-empty strings of an SDK slice, each once, in order.
func strList(ptrs []*string) []string {
	res := make([]string, 0, len(ptrs))
	for _, p := range ptrs {
		if p != nil && *p != "" && !slices.Contains(res, *p) {
			res = append(res, *p)
		}
	}
	return res
}

// pickByID returns the indexed resources the IDs name, in the order of the
// IDs. An ID the index does not hold is left out.
func pickByID[T any](idx map[string]T, ids []string) []any {
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		if it, ok := idx[id]; ok {
			res = append(res, it)
		}
	}
	return res
}

// diskIndex indexes the cached disk list by disk ID.
func diskIndex(runtime *plugin.Runtime) (map[string]*mqlTencentcloudCbsDisk, error) {
	root, err := cbsRoot(runtime)
	if err != nil {
		return nil, err
	}
	return root.diskIdx.get(root.GetDisks(), func(d *mqlTencentcloudCbsDisk) string { return d.DiskId.Data })
}

// autoSnapshotPolicyIndex indexes the cached scheduled snapshot policy list
// by policy ID.
func autoSnapshotPolicyIndex(runtime *plugin.Runtime) (map[string]*mqlTencentcloudCbsAutoSnapshotPolicy, error) {
	root, err := cbsRoot(runtime)
	if err != nil {
		return nil, err
	}
	return root.autoSnapshotPolicyIdx.get(root.GetAutoSnapshotPolicies(), func(p *mqlTencentcloudCbsAutoSnapshotPolicy) string {
		return p.AutoSnapshotPolicyId.Data
	})
}

// autoSnapshotPoliciesByID resolves policy IDs through the cached policy
// list. An ID the list does not hold is left out.
func autoSnapshotPoliciesByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	idx, err := autoSnapshotPolicyIndex(runtime)
	if err != nil {
		return nil, err
	}
	return pickByID(idx, ids), nil
}

func (r *mqlTencentcloudCbs) snapshots() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	return perRegion(r.MqlRuntime, "cbs:DescribeSnapshots", func(region string) ([]any, error) {
		client, err := conn.CBS(region)
		if err != nil {
			return nil, err
		}
		snapshots, err := fetchCbsSnapshots(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(snapshots))
		for _, s := range snapshots {
			res2, err := CreateResource(r.MqlRuntime, "tencentcloud.cbs.snapshot", cbsSnapshotArgs(region, s))
			if err != nil {
				return nil, err
			}
			snapshot := res2.(*mqlTencentcloudCbsSnapshot)
			snapshot.cacheDiskID = strVal(s.DiskId)
			snapshot.cacheAutoSnapshotPolicyID = strVal(s.AutoSnapshotPolicyId)
			snapshot.cacheImageIDs = cbsSnapshotImageIDs(s.Images)
			res = append(res, snapshot)
		}
		return res, nil
	})
}

type mqlTencentcloudCbsSnapshotInternal struct {
	cacheDiskID               string
	cacheAutoSnapshotPolicyID string
	cacheImageIDs             []string
}

// cbsSnapshotTypeShared is the type of a snapshot another account shared
// with this one.
const cbsSnapshotTypeShared = "SHARED_SNAPSHOT"

func cbsSnapshotArgs(region string, s *cbs.Snapshot) map[string]*llx.RawData {
	var zone string
	var projectID int64
	if s.Placement != nil {
		zone = strVal(s.Placement.Zone)
		projectID = u64Val(s.Placement.ProjectId)
	}
	// A snapshot that is kept permanently has no expiry, whatever the
	// deadline field holds.
	var expiresAt *time.Time
	if s.IsPermanent == nil || !*s.IsPermanent {
		expiresAt = parseTencentTime(s.DeadlineTime)
	}
	return map[string]*llx.RawData{
		"__id":             llx.StringData("tencentcloud.cbs.snapshot/" + region + "/" + strVal(s.SnapshotId)),
		"snapshotId":       llx.StringDataPtr(s.SnapshotId),
		"name":             llx.StringDataPtr(s.SnapshotName),
		"region":           llx.StringData(region),
		"zone":             llx.StringData(zone),
		"projectId":        llx.IntData(projectID),
		"state":            llx.StringDataPtr(s.SnapshotState),
		"type":             llx.StringDataPtr(s.SnapshotType),
		"encrypted":        llx.BoolDataPtr(s.Encrypt),
		"diskUsage":        llx.StringDataPtr(s.DiskUsage),
		"diskSizeGb":       llx.IntDataPtr(u64Ptr(s.DiskSize)),
		"permanent":        llx.BoolDataPtr(s.IsPermanent),
		"locked":           llx.BoolDataPtr(s.IsLocked),
		"copiedFromRemote": llx.BoolDataPtr(s.CopyFromRemote),
		"shareCount":       llx.IntDataPtr(u64Ptr(s.ShareReference)),
		"imageCount":       llx.IntDataPtr(u64Ptr(s.ImageCount)),
		"createdAt":        llx.TimeDataPtr(parseTencentTime(s.CreateTime)),
		"updatedAt":        llx.TimeDataPtr(parseTencentTime(s.LatestModifyTime)),
		"expiresAt":        llx.TimeDataPtr(expiresAt),
		"sharedAt":         llx.TimeDataPtr(parseTencentTime(s.TimeStartShare)),
		"tags":             llx.MapData(tagMap(s.Tags, func(t *cbs.Tag) (*string, *string) { return t.Key, t.Value }), types.String),
	}
}

// u64Ptr narrows an SDK *uint64 to the *int64 MQL integers use, keeping nil.
func u64Ptr(v *uint64) *int64 {
	if v == nil {
		return nil
	}
	n := int64(*v)
	return &n
}

// positiveU64 is u64Ptr for a value whose 0 means that it is not set.
func positiveU64(v *uint64) *int64 {
	if v == nil || *v == 0 {
		return nil
	}
	return u64Ptr(v)
}

// cbsSnapshotImageIDs returns the IDs of the images a snapshot reports.
func cbsSnapshotImageIDs(images []*cbs.Image) []string {
	res := make([]string, 0, len(images))
	for _, img := range images {
		if img != nil && strVal(img.ImageId) != "" && !slices.Contains(res, *img.ImageId) {
			res = append(res, *img.ImageId)
		}
	}
	return res
}

func (r *mqlTencentcloudCbsSnapshot) disk() (*mqlTencentcloudCbsDisk, error) {
	if r.cacheDiskID == "" {
		r.Disk.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	idx, err := diskIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	disk, ok := idx[r.cacheDiskID]
	if !ok {
		// The disk was deleted after the snapshot was taken, or it is in a
		// region out of scope.
		r.Disk.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return disk, nil
}

func (r *mqlTencentcloudCbsSnapshot) autoSnapshotPolicy() (*mqlTencentcloudCbsAutoSnapshotPolicy, error) {
	if r.cacheAutoSnapshotPolicyID == "" {
		r.AutoSnapshotPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	idx, err := autoSnapshotPolicyIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	policy, ok := idx[r.cacheAutoSnapshotPolicyID]
	if !ok {
		r.AutoSnapshotPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return policy, nil
}

func (r *mqlTencentcloudCbsSnapshot) images() ([]any, error) {
	if len(r.cacheImageIDs) == 0 {
		return []any{}, nil
	}
	root, err := cvmRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := root.imageIdx.get(root.GetImages(), func(i *mqlTencentcloudCvmImage) string { return i.ImageId.Data })
	if err != nil {
		return nil, err
	}
	return pickByID(idx, r.cacheImageIDs), nil
}

func (r *mqlTencentcloudCbsSnapshot) sharedWithAccounts() ([]any, error) {
	// A snapshot another account shared with this one is not this account's
	// to share.
	if r.Type.Data == cbsSnapshotTypeShared {
		return []any{}, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	client, err := conn.CBS(r.Region.Data)
	if err != nil {
		return nil, err
	}
	accounts, err := fetchCbsSnapshotSharedAccounts(client, r.SnapshotId.Data)
	if err != nil {
		return nil, classifyError(err, "cbs:DescribeSnapshotSharePermission")
	}
	res := make([]any, 0, len(accounts))
	for _, a := range accounts {
		res = append(res, a)
	}
	return res, nil
}

// initTencentcloudCbsSnapshot resolves a snapshot by snapshotId through the
// cached snapshot list.
func initTencentcloudCbsSnapshot(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cbs.snapshot", args,
		rootList(runtime, "tencentcloud.cbs", (*mqlTencentcloudCbs).GetSnapshots),
		selector[*mqlTencentcloudCbsSnapshot]{"snapshotId", func(s *mqlTencentcloudCbsSnapshot) any { return s.SnapshotId.Data }},
	)
}

func (r *mqlTencentcloudCbs) autoSnapshotPolicies() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	return perRegion(r.MqlRuntime, "cbs:DescribeAutoSnapshotPolicies", func(region string) ([]any, error) {
		client, err := conn.CBS(region)
		if err != nil {
			return nil, err
		}
		policies, err := fetchCbsAutoSnapshotPolicies(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(policies))
		for _, p := range policies {
			res2, err := CreateResource(r.MqlRuntime, "tencentcloud.cbs.autoSnapshotPolicy", cbsAutoSnapshotPolicyArgs(region, p))
			if err != nil {
				return nil, err
			}
			policy := res2.(*mqlTencentcloudCbsAutoSnapshotPolicy)
			policy.cacheDiskIDs = strList(p.DiskIdSet)
			policy.cacheInstanceIDs = strList(p.InstanceIdSet)
			res = append(res, policy)
		}
		return res, nil
	})
}

type mqlTencentcloudCbsAutoSnapshotPolicyInternal struct {
	cacheDiskIDs     []string
	cacheInstanceIDs []string
}

func cbsAutoSnapshotPolicyArgs(region string, p *cbs.AutoSnapshotPolicy) map[string]*llx.RawData {
	// Snapshots that are kept permanently have no retention in days,
	// whatever the retention field holds.
	var retentionDays *int64
	if p.IsPermanent == nil || !*p.IsPermanent {
		retentionDays = positiveU64(p.RetentionDays)
	}
	var crossAccountCopy *bool
	if p.IsCopyToRemote != nil {
		v := *p.IsCopyToRemote != 0
		crossAccountCopy = &v
	}
	return map[string]*llx.RawData{
		"__id":                    llx.StringData("tencentcloud.cbs.autoSnapshotPolicy/" + region + "/" + strVal(p.AutoSnapshotPolicyId)),
		"autoSnapshotPolicyId":    llx.StringDataPtr(p.AutoSnapshotPolicyId),
		"name":                    llx.StringDataPtr(p.AutoSnapshotPolicyName),
		"region":                  llx.StringData(region),
		"state":                   llx.StringDataPtr(p.AutoSnapshotPolicyState),
		"enabled":                 llx.BoolDataPtr(p.IsActivated),
		"permanent":               llx.BoolDataPtr(p.IsPermanent),
		"retentionDays":           llx.IntDataPtr(retentionDays),
		"retentionMonths":         llx.IntDataPtr(positiveU64(p.RetentionMonths)),
		"retentionCount":          llx.IntDataPtr(positiveU64(p.RetentionAmount)),
		"schedule":                llx.ArrayData(cbsPolicySchedule(p.Policy), types.Dict),
		"nextTriggerAt":           llx.TimeDataPtr(parseTencentTime(p.NextTriggerTime)),
		"createdAt":               llx.TimeDataPtr(parseTencentTime(p.CreateTime)),
		"crossAccountCopyEnabled": llx.BoolDataPtr(crossAccountCopy),
		"copyToAccountId":         llx.StringDataPtr(nonEmpty(p.CopyToAccountUin)),
		"copyFromAccountId":       llx.StringDataPtr(nonEmpty(p.CopyFromAccountUin)),
		"tags":                    llx.MapData(tagMap(p.Tags, func(t *cbs.Tag) (*string, *string) { return t.Key, t.Value }), types.String),
	}
}

// cbsPolicySchedule converts the trigger times of a scheduled snapshot
// policy into dicts.
func cbsPolicySchedule(entries []*cbs.Policy) []any {
	res := make([]any, 0, len(entries))
	for _, e := range entries {
		if e == nil {
			continue
		}
		var intervalDays any
		if n := positiveU64(e.IntervalDays); n != nil {
			intervalDays = *n
		}
		res = append(res, map[string]any{
			"hours":        u64List(e.Hour),
			"daysOfWeek":   u64List(e.DayOfWeek),
			"daysOfMonth":  u64List(e.DayOfMonth),
			"intervalDays": intervalDays,
		})
	}
	return res
}

// u64List converts an SDK slice of numbers, dropping nil entries.
func u64List(ptrs []*uint64) []any {
	res := make([]any, 0, len(ptrs))
	for _, p := range ptrs {
		if p != nil {
			res = append(res, int64(*p))
		}
	}
	return res
}

func (r *mqlTencentcloudCbsAutoSnapshotPolicy) disks() ([]any, error) {
	if len(r.cacheDiskIDs) == 0 {
		return []any{}, nil
	}
	idx, err := diskIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return pickByID(idx, r.cacheDiskIDs), nil
}

func (r *mqlTencentcloudCbsAutoSnapshotPolicy) instances() ([]any, error) {
	if len(r.cacheInstanceIDs) == 0 {
		return []any{}, nil
	}
	root, err := cvmRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := root.instanceIdx.get(root.GetInstances(), func(i *mqlTencentcloudCvmInstance) string { return i.InstanceId.Data })
	if err != nil {
		return nil, err
	}
	return pickByID(idx, r.cacheInstanceIDs), nil
}

// initTencentcloudCbsAutoSnapshotPolicy resolves a scheduled snapshot policy
// by autoSnapshotPolicyId through the cached policy list.
func initTencentcloudCbsAutoSnapshotPolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cbs.autoSnapshotPolicy", args,
		rootList(runtime, "tencentcloud.cbs", (*mqlTencentcloudCbs).GetAutoSnapshotPolicies),
		selector[*mqlTencentcloudCbsAutoSnapshotPolicy]{"autoSnapshotPolicyId", func(p *mqlTencentcloudCbsAutoSnapshotPolicy) any {
			return p.AutoSnapshotPolicyId.Data
		}},
	)
}
