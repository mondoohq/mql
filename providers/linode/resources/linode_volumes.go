// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type mqlLinodeVolumeInternal struct {
	cacheLinodeID *int
}

func (r *mqlLinode) volumes() ([]any, error) {
	vols, err := conn(r.MqlRuntime).Client().ListVolumes(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeVolumes)
	}
	out := make([]any, 0, len(vols))
	for i := range vols {
		v := vols[i]
		res, err := CreateResource(r.MqlRuntime, "linode.volume", map[string]*llx.RawData{
			"__id":           llx.StringData(fmt.Sprintf("linode.volume/%d", v.ID)),
			"id":             llx.IntData(v.ID),
			"label":          llx.StringData(v.Label),
			"status":         llx.StringData(string(v.Status)),
			"region":         llx.StringData(v.Region),
			"sizeGb":         llx.IntData(v.Size),
			"filesystemPath": optString(v.FilesystemPath),
			"hardwareType":   optString(v.HardwareType),
			"encrypted":      enabledFlag(v.Encryption),
			"tags":           strArrayData(v.Tags),
			"createdAt":      llx.TimeDataPtr(v.Created),
			"updatedAt":      llx.TimeDataPtr(v.Updated),
		})
		if err != nil {
			return nil, err
		}
		m := res.(*mqlLinodeVolume)
		m.cacheLinodeID = v.LinodeID
		out = append(out, m)
	}
	return out, nil
}

func (r *mqlLinodeVolume) id() (string, error) {
	return fmt.Sprintf("linode.volume/%d", r.Id.Data), nil
}

func (r *mqlLinodeVolume) instance() (*mqlLinodeInstance, error) {
	if r.cacheLinodeID == nil || *r.cacheLinodeID == 0 {
		r.Instance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.instanceIndex()
	if err != nil {
		return nil, err
	}
	if inst, ok := idx[int64(*r.cacheLinodeID)]; ok {
		return inst, nil
	}
	r.Instance.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
