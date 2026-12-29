// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/ovhcloud/connection"
)

// volumeSnapshotRecord is one element of GET
// /cloud/project/{serviceName}/volume/snapshot.
type volumeSnapshotRecord struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Description  string  `json:"description"`
	Region       string  `json:"region"`
	Status       string  `json:"status"`
	Size         int64   `json:"size"`
	VolumeID     string  `json:"volumeId"`
	CreationDate ovhTime `json:"creationDate"`
}

type mqlOvhcloudCloudProjectVolumeSnapshotInternal struct {
	projectID string
	volumeID  string
}

func (r *mqlOvhcloudCloudProject) volumeSnapshots() ([]any, error) {
	var recs []volumeSnapshotRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/volume/snapshot", "publicCloudProject:apiovh:volume/snapshot/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		s, err := newResource[*mqlOvhcloudCloudProjectVolumeSnapshot](r.MqlRuntime, ResourceOvhcloudCloudProjectVolumeSnapshot, map[string]*llx.RawData{
			"__id":        llx.StringData("volumeSnapshot/" + r.Id.Data + "/" + rec.ID),
			"id":          llx.StringData(rec.ID),
			"name":        llx.StringData(rec.Name),
			"description": llx.StringData(rec.Description),
			"region":      llx.StringData(rec.Region),
			"status":      llx.StringData(rec.Status),
			"sizeGb":      llx.IntData(rec.Size),
			"createdAt":   rec.CreationDate.data(),
		})
		if err != nil {
			return nil, err
		}
		s.projectID = r.Id.Data
		s.volumeID = rec.VolumeID
		res = append(res, s)
	}
	return res, nil
}

// volumeByID resolves a volume id through the project's volume list, read
// once for every snapshot and backup. It returns nil when the id is empty or
// names no volume of the project, as for a volume deleted since.
func (r *mqlOvhcloudCloudProject) volumeByID(id string) (*mqlOvhcloudCloudProjectVolume, error) {
	if id == "" {
		return nil, nil
	}
	index, err := r.volumeIndex.get(func() (map[string]any, error) {
		list := r.GetVolumes()
		if list.Error != nil {
			return nil, list.Error
		}
		return indexBy(list.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectVolume).Id.Data }), nil
	})
	if err != nil {
		return nil, err
	}
	if v, ok := index[id]; ok {
		return v.(*mqlOvhcloudCloudProjectVolume), nil
	}
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectVolumeSnapshot) volume() (*mqlOvhcloudCloudProjectVolume, error) {
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	v, err := p.volumeByID(r.volumeID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		setNull(&r.Volume)
	}
	return v, nil
}

// groupByKey groups the elements of list by key, in the order of the list.
// Elements with an empty key are left out.
func groupByKey(list []any, key func(any) string) map[string][]any {
	m := map[string][]any{}
	for _, x := range list {
		if k := key(x); k != "" {
			m[k] = append(m[k], x)
		}
	}
	return m
}

func (r *mqlOvhcloudCloudProjectVolume) snapshots() ([]any, error) {
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	byVolume, err := p.snapshotsByVolume.get(func() (map[string][]any, error) {
		list := p.GetVolumeSnapshots()
		if list.Error != nil {
			return nil, list.Error
		}
		return groupByKey(list.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectVolumeSnapshot).volumeID }), nil
	})
	if err != nil {
		return nil, err
	}
	if snaps := byVolume[r.Id.Data]; snaps != nil {
		return snaps, nil
	}
	return []any{}, nil
}

// volumeBackupRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/volumeBackup.
type volumeBackupRecord struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Region       string  `json:"region"`
	Status       string  `json:"status"`
	Size         int64   `json:"size"`
	VolumeID     string  `json:"volumeId"`
	CreationDate ovhTime `json:"creationDate"`
}

type mqlOvhcloudCloudProjectVolumeBackupInternal struct {
	projectID string
	volumeID  string
}

// volumeBackups lists the volume backups of every region of the project, one
// call per region, in region order.
func (r *mqlOvhcloudCloudProject) volumeBackups() ([]any, error) {
	names, err := r.regionNames()
	if err != nil {
		return nil, err
	}
	perRegion := forEachConcurrent(names, regionFetchConcurrency, func(region string) ([]volumeBackupRecord, error) {
		var recs []volumeBackupRecord
		err := apiGet(r.MqlRuntime, r.basePath()+"/region/"+esc(region)+"/volumeBackup", "publicCloudProject:apiovh:region/volumeBackup/get", &recs)
		return recs, err
	})

	res := []any{}
	refusals := map[string]error{}
	var firstRefusal error
	answered := false
	for i, region := range names {
		if err := perRegion[i].err; err != nil {
			// A region without the volume backup service answers 400 or 404.
			// A refused region is a partial result: keep the other regions'
			// backups (ADR 046 §8). Anything else fails the list, which
			// would otherwise be short without saying so.
			refused := errors.Is(err, llx.ErrForbidden)
			if !refused && !connection.IsBadRequest(err) && !connection.IsNotFound(err) {
				return nil, err
			}
			if refused {
				refusals[region] = err
				if firstRefusal == nil {
					firstRefusal = err
				}
			}
			logSkippedPartition("volume backup region", r.Id.Data, region, err)
			continue
		}
		answered = true
		for _, rec := range perRegion[i].value {
			if rec.Region == "" {
				rec.Region = region
			}
			b, err := newResource[*mqlOvhcloudCloudProjectVolumeBackup](r.MqlRuntime, ResourceOvhcloudCloudProjectVolumeBackup, map[string]*llx.RawData{
				"__id":      llx.StringData("volumeBackup/" + r.Id.Data + "/" + rec.Region + "/" + rec.ID),
				"id":        llx.StringData(rec.ID),
				"name":      llx.StringData(rec.Name),
				"region":    llx.StringData(rec.Region),
				"status":    llx.StringData(rec.Status),
				"sizeGb":    llx.IntData(rec.Size),
				"createdAt": rec.CreationDate.data(),
			})
			if err != nil {
				return nil, err
			}
			b.projectID = r.Id.Data
			b.volumeID = rec.VolumeID
			res = append(res, b)
		}
	}
	if !answered && firstRefusal != nil {
		// No region could be read, so an empty list would claim that the
		// project has no volume backups.
		return nil, firstRefusal
	}
	r.backupRefusalsMu.Lock()
	r.backupRefusals = refusals
	r.backupRefusalsMu.Unlock()
	return res, nil
}

func (r *mqlOvhcloudCloudProjectVolumeBackup) volume() (*mqlOvhcloudCloudProjectVolume, error) {
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	v, err := p.volumeByID(r.volumeID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		setNull(&r.Volume)
	}
	return v, nil
}

// backups are the volume's backups out of the project's list. When the
// volume's own region refused the read, the answer is that refusal: the
// project's list only leaves the region out, and an empty list here would
// say that the volume has no backup.
func (r *mqlOvhcloudCloudProjectVolume) backups() ([]any, error) {
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	list := p.GetVolumeBackups()
	if list.Error != nil {
		return nil, list.Error
	}
	p.backupRefusalsMu.Lock()
	refusal := p.backupRefusals[r.Region.Data]
	p.backupRefusalsMu.Unlock()
	if refusal != nil {
		return nil, refusal
	}
	byVolume, err := p.backupsByVolume.get(func() (map[string][]any, error) {
		return groupByKey(list.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectVolumeBackup).volumeID }), nil
	})
	if err != nil {
		return nil, err
	}
	if backups := byVolume[r.Id.Data]; backups != nil {
		return backups, nil
	}
	return []any{}, nil
}

// instanceSnapshotRecord is one element of GET
// /cloud/project/{serviceName}/snapshot. The route answers with images: a
// snapshot of an instance is a private image of the project.
type instanceSnapshotRecord struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Region       string  `json:"region"`
	Visibility   string  `json:"visibility"`
	Status       string  `json:"status"`
	Size         float64 `json:"size"`
	MinDisk      int64   `json:"minDisk"`
	CreationDate ovhTime `json:"creationDate"`
}

func (r *mqlOvhcloudCloudProject) instanceSnapshots() ([]any, error) {
	var recs []instanceSnapshotRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/snapshot", "publicCloudProject:apiovh:snapshot/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		s, err := CreateResource(r.MqlRuntime, ResourceOvhcloudCloudProjectInstanceSnapshot, map[string]*llx.RawData{
			// Like image ids, snapshot ids are unique only within a region.
			"__id":       llx.StringData("instanceSnapshot/" + r.Id.Data + "/" + rec.Region + "/" + rec.ID),
			"id":         llx.StringData(rec.ID),
			"name":       llx.StringData(rec.Name),
			"region":     llx.StringData(rec.Region),
			"visibility": llx.StringData(rec.Visibility),
			"status":     llx.StringData(rec.Status),
			"sizeGb":     llx.FloatData(rec.Size),
			"minDiskGb":  llx.IntData(rec.MinDisk),
			"createdAt":  rec.CreationDate.data(),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, s)
	}
	return res, nil
}
