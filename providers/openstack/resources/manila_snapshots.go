// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/sharedfilesystems/v2/snapshots"
	"github.com/gophercloud/gophercloud/v2/pagination"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// shareSnapshotPageSize is the number of snapshots asked for per request.
const shareSnapshotPageSize = 500

// listShareSnapshots reads every share snapshot the token can see. Manila
// pages snapshots by limit and offset. gophercloud's pager moves the offset on
// by the limit it asked for, which skips snapshots when the cloud answers with
// fewer than that, so the walk is done here: the offset moves on by what came
// back, and it ends on an empty page. A page that brings no snapshot not seen
// before ends the walk too, so a cloud that ignores the offset cannot hold it
// in a loop.
func listShareSnapshots(client *gophercloud.ServiceClient, pageSize int) ([]snapshots.Snapshot, error) {
	var all []snapshots.Snapshot
	seen := map[string]struct{}{}
	for offset := 0; ; {
		var page []snapshots.Snapshot
		opts := snapshots.ListOpts{Limit: pageSize, Offset: offset}
		err := snapshots.ListDetail(client, opts).EachPage(ctx(), func(_ context.Context, p pagination.Page) (bool, error) {
			var err error
			page, err = snapshots.ExtractSnapshots(p)
			// One page per request; the next one is asked for below.
			return false, err
		})
		if err != nil {
			if manilaMicroversionUnsupported(err) {
				return nil, nil
			}
			return nil, classifyResponseError(err)
		}
		fresh := 0
		for _, s := range page {
			if _, ok := seen[s.ID]; ok {
				continue
			}
			seen[s.ID] = struct{}{}
			all = append(all, s)
			fresh++
		}
		if fresh == 0 {
			return all, nil
		}
		offset += len(page)
	}
}

// listedShareSnapshot returns the snapshot with the given id from a snapshot
// list, or nil when the list does not hold it.
func listedShareSnapshot(list []any, id string) *mqlOpenstackSharedfilesystemSnapshot {
	for _, raw := range list {
		if s, ok := raw.(*mqlOpenstackSharedfilesystemSnapshot); ok && s.Id.Data == id {
			return s
		}
	}
	return nil
}

// snapshotsOfShare returns the snapshots of a snapshot list that were created
// from the share.
func snapshotsOfShare(list []any, shareID string) []any {
	out := []any{}
	for _, raw := range list {
		if s, ok := raw.(*mqlOpenstackSharedfilesystemSnapshot); ok && s.cacheShareID == shareID {
			out = append(out, s)
		}
	}
	return out
}

// ---- openstack.sharedfilesystem.snapshot ----

type mqlOpenstackSharedfilesystemSnapshotInternal struct {
	cacheShareID   string
	cacheProjectID string
}

func (r *mqlOpenstackSharedfilesystemSnapshot) id() (string, error) {
	return "openstack.sharedfilesystem.snapshot/" + r.Id.Data, nil
}

func (o *mqlOpenstack) shareSnapshots() ([]any, error) {
	client, err := conn(o.MqlRuntime).SharedFileSystemClient()
	if err != nil {
		if serviceMissing(err) {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := listShareSnapshots(client, shareSnapshotPageSize)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for i := range items {
		s := &items[i]
		res, err := CreateResource(o.MqlRuntime, "openstack.sharedfilesystem.snapshot", map[string]*llx.RawData{
			"__id":        llx.StringData("openstack.sharedfilesystem.snapshot/" + s.ID),
			"id":          llx.StringData(s.ID),
			"name":        llx.StringData(s.Name),
			"description": llx.StringData(s.Description),
			"status":      llx.StringData(s.Status),
			"shareProto":  llx.StringData(s.ShareProto),
			"size":        llx.IntData(int64(s.Size)),
			"shareSize":   llx.IntData(int64(s.ShareSize)),
			"createdAt":   llx.TimeDataPtr(timePtr(s.CreatedAt)),
		})
		if err != nil {
			return nil, err
		}
		mqlSnapshot := res.(*mqlOpenstackSharedfilesystemSnapshot)
		mqlSnapshot.cacheShareID = s.ShareID
		mqlSnapshot.cacheProjectID = s.ProjectID
		out = append(out, mqlSnapshot)
	}
	return out, nil
}

// share resolves the share through the share list, so a snapshot whose share
// is gone reports null, not a share with nothing but an id.
func (r *mqlOpenstackSharedfilesystemSnapshot) share() (*mqlOpenstackSharedfilesystemShare, error) {
	null := func() (*mqlOpenstackSharedfilesystemShare, error) {
		r.Share.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if r.cacheShareID == "" {
		return null()
	}
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetShares()
	if list.Error != nil {
		return nil, list.Error
	}
	if s := listedShare(list.Data, r.cacheShareID); s != nil {
		return s, nil
	}
	return null()
}

func (r *mqlOpenstackSharedfilesystemSnapshot) project() (*mqlOpenstackProject, error) {
	return resolveProject(r.MqlRuntime, r.cacheProjectID, &r.Project)
}

// sourceSnapshot resolves the snapshot the share was created from through the
// snapshot list.
func (r *mqlOpenstackSharedfilesystemShare) sourceSnapshot() (*mqlOpenstackSharedfilesystemSnapshot, error) {
	null := func() (*mqlOpenstackSharedfilesystemSnapshot, error) {
		r.SourceSnapshot.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if r.SnapshotId.Data == "" {
		return null()
	}
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetShareSnapshots()
	if list.Error != nil {
		return nil, list.Error
	}
	if s := listedShareSnapshot(list.Data, r.SnapshotId.Data); s != nil {
		return s, nil
	}
	return null()
}

func (r *mqlOpenstackSharedfilesystemShare) snapshots() ([]any, error) {
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetShareSnapshots()
	if list.Error != nil {
		return nil, list.Error
	}
	return snapshotsOfShare(list.Data, r.Id.Data), nil
}
