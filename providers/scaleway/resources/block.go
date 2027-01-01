// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"slices"
	"strings"
	"time"

	block "github.com/scaleway/scaleway-sdk-go/api/block/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

const permBlockStorageReadOnly = "BlockStorageReadOnly"

// listBlockZones lists a Block Storage collection in every zone of the
// connection.
func listBlockZones[T any](runtime *plugin.Runtime, list func(api *block.API, org *string, z scw.Zone) ([]T, error)) ([]T, error) {
	api := block.NewAPI(conn(runtime).Client())
	org := conn(runtime).OrganizationID()
	return listAllZones(runtime, api.Zones(), permBlockStorageReadOnly, func(z scw.Zone) ([]T, error) {
		return list(api, &org, z)
	})
}

// blockReferences renders the references of a volume or snapshot.
func blockReferences(refs []*block.Reference) []any {
	out := make([]any, 0, len(refs))
	for _, ref := range refs {
		if ref == nil {
			continue
		}
		// A dict holds no time values, so the date is an RFC 3339 string.
		var createdAt any
		if ref.CreatedAt != nil {
			createdAt = ref.CreatedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, map[string]any{
			"id":                  ref.ID,
			"productResourceType": ref.ProductResourceType,
			"productResourceId":   ref.ProductResourceID,
			"type":                string(ref.Type),
			"status":              string(ref.Status),
			"createdAt":           createdAt,
		})
	}
	return out
}

// blockReferenced reports whether at least one reference is not detached.
func blockReferenced(refs []*block.Reference) bool {
	for _, ref := range refs {
		if ref != nil && ref.Status != block.ReferenceStatusDetached {
			return true
		}
	}
	return false
}

// blockReferencedIDs returns the product resources the references name, once
// each, leaving out detached references.
func blockReferencedIDs(refs []*block.Reference) []string {
	ids := []string{}
	for _, ref := range refs {
		if ref == nil || ref.ProductResourceID == "" || ref.Status == block.ReferenceStatusDetached {
			continue
		}
		if !slices.Contains(ids, ref.ProductResourceID) {
			ids = append(ids, ref.ProductResourceID)
		}
	}
	return ids
}

// blockKeyID returns the Key Manager key id of a volume or snapshot, without
// a leading locality.
func blockKeyID(p *string) string {
	id := strPtr(p)
	if i := strings.LastIndex(id, "/"); i >= 0 {
		id = id[i+1:]
	}
	return id
}

// ---- volumes ----

type mqlScalewayBlockVolumeInternal struct {
	cacheProjectID        string
	cacheParentSnapshotID string
	cacheKeyID            string
	// cacheReferencedIDs holds the product resources that reference the
	// volume.
	cacheReferencedIDs []string
}

func (r *mqlScaleway) blockVolumes() ([]any, error) {
	vols, err := listBlockZones(r.MqlRuntime, func(api *block.API, org *string, z scw.Zone) ([]*block.Volume, error) {
		resp, err := api.ListVolumes(&block.ListVolumesRequest{Zone: z, OrganizationID: org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Volumes, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(vols))
	for _, v := range vols {
		if v == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.block.volume", blockVolumeArgs(v))
		if err != nil {
			return nil, err
		}
		mv := res.(*mqlScalewayBlockVolume)
		mv.cacheProjectID = v.ProjectID
		mv.cacheParentSnapshotID = strPtr(v.ParentSnapshotID)
		mv.cacheKeyID = blockKeyID(v.KmsKeyID)
		mv.cacheReferencedIDs = blockReferencedIDs(v.References)
		out = append(out, res)
	}
	return out, nil
}

func blockVolumeArgs(v *block.Volume) map[string]*llx.RawData {
	storageClass, iops := llx.NilData, llx.NilData
	if v.Specs != nil {
		storageClass = llx.StringData(string(v.Specs.Class))
		iops = uint32PtrData(v.Specs.PerfIops)
	}
	return map[string]*llx.RawData{
		"__id":           llx.StringData("scaleway.block.volume/" + string(v.Zone) + "/" + v.ID),
		"id":             llx.StringData(v.ID),
		"name":           llx.StringData(v.Name),
		"type":           llx.StringData(v.Type),
		"storageClass":   storageClass,
		"iops":           iops,
		"sizeBytes":      llx.IntData(int64(v.Size)),
		"status":         llx.StringData(string(v.Status)),
		"zone":           llx.StringData(string(v.Zone)),
		"tags":           llx.ArrayData(tagsToAny(v.Tags), types.String),
		"createdAt":      llx.TimeDataPtr(v.CreatedAt),
		"updatedAt":      llx.TimeDataPtr(v.UpdatedAt),
		"lastDetachedAt": llx.TimeDataPtr(v.LastDetachedAt),
		"references":     llx.ArrayData(blockReferences(v.References), types.Dict),
		"attached":       llx.BoolData(blockReferenced(v.References)),
	}
}

func (r *mqlScalewayBlockVolume) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayBlockVolume) servers() ([]any, error) {
	if len(r.cacheReferencedIDs) == 0 {
		return []any{}, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	servers := rt.GetInstanceServers()
	if servers.Error != nil {
		return nil, servers.Error
	}
	return pickIndexed(r.MqlRuntime, servers.Data, r.cacheReferencedIDs, func(s *mqlScalewayInstanceServer) string { return s.Id.Data })
}

func (r *mqlScalewayBlockVolume) parentSnapshot() (*mqlScalewayBlockSnapshot, error) {
	if r.cacheParentSnapshotID == "" {
		r.ParentSnapshot.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	snaps := rt.GetBlockSnapshots()
	if snaps.Error != nil {
		return nil, snaps.Error
	}
	s, ok, err := lookupByID(r.MqlRuntime, snaps.Data, r.cacheParentSnapshotID, func(s *mqlScalewayBlockSnapshot) string { return s.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.ParentSnapshot.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}

func (r *mqlScalewayBlockVolume) snapshots() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	snaps := rt.GetBlockSnapshots()
	if snaps.Error != nil {
		return nil, snaps.Error
	}
	id := r.Id.Data
	return filterList(snaps.Data, func(s *mqlScalewayBlockSnapshot) bool { return s.cacheParentVolumeID == id }), nil
}

func (r *mqlScalewayBlockVolume) key() (*mqlScalewayKeyManagerKey, error) {
	return blockKey(r.MqlRuntime, &r.Key, r.cacheKeyID, "volume", r.Id.Data)
}

// blockKey resolves the Key Manager key of a volume or snapshot. An empty id
// reads null; a key that is named but not listed is an error, so that it
// does not read as "no customer-managed key".
func blockKey(runtime *plugin.Runtime, field *plugin.TValue[*mqlScalewayKeyManagerKey], keyID, kind, ownerID string) (*mqlScalewayKeyManagerKey, error) {
	if keyID == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	k, ok, err := keyByID(runtime, keyID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, llx.NotFound(fmt.Errorf("scaleway.keyManager.key %q of Block Storage %s %q was not found", keyID, kind, ownerID))
	}
	return k, nil
}

// ---- snapshots ----

type mqlScalewayBlockSnapshotInternal struct {
	cacheProjectID      string
	cacheParentVolumeID string
	cacheKeyID          string
}

func (r *mqlScaleway) blockSnapshots() ([]any, error) {
	snaps, err := listBlockZones(r.MqlRuntime, func(api *block.API, org *string, z scw.Zone) ([]*block.Snapshot, error) {
		resp, err := api.ListSnapshots(&block.ListSnapshotsRequest{Zone: z, OrganizationID: org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Snapshots, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(snaps))
	for _, s := range snaps {
		if s == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.block.snapshot", blockSnapshotArgs(s))
		if err != nil {
			return nil, err
		}
		ms := res.(*mqlScalewayBlockSnapshot)
		ms.cacheProjectID = s.ProjectID
		if s.ParentVolume != nil {
			ms.cacheParentVolumeID = s.ParentVolume.ID
		}
		ms.cacheKeyID = blockKeyID(s.KmsKeyID)
		out = append(out, res)
	}
	return out, nil
}

func blockSnapshotArgs(s *block.Snapshot) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData("scaleway.block.snapshot/" + string(s.Zone) + "/" + s.ID),
		"id":           llx.StringData(s.ID),
		"name":         llx.StringData(s.Name),
		"sizeBytes":    llx.IntData(int64(s.Size)),
		"status":       llx.StringData(string(s.Status)),
		"storageClass": llx.StringData(string(s.Class)),
		"public":       llx.BoolData(s.Public),
		"zone":         llx.StringData(string(s.Zone)),
		"tags":         llx.ArrayData(tagsToAny(s.Tags), types.String),
		"createdAt":    llx.TimeDataPtr(s.CreatedAt),
		"updatedAt":    llx.TimeDataPtr(s.UpdatedAt),
		"references":   llx.ArrayData(blockReferences(s.References), types.Dict),
	}
}

func (r *mqlScalewayBlockSnapshot) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayBlockSnapshot) parentVolume() (*mqlScalewayBlockVolume, error) {
	if r.cacheParentVolumeID == "" {
		r.ParentVolume.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	vols := rt.GetBlockVolumes()
	if vols.Error != nil {
		return nil, vols.Error
	}
	v, ok, err := lookupByID(r.MqlRuntime, vols.Data, r.cacheParentVolumeID, func(v *mqlScalewayBlockVolume) string { return v.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.ParentVolume.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return v, nil
}

func (r *mqlScalewayBlockSnapshot) key() (*mqlScalewayKeyManagerKey, error) {
	return blockKey(r.MqlRuntime, &r.Key, r.cacheKeyID, "snapshot", r.Id.Data)
}
