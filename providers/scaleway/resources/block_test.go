// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	block "github.com/scaleway/scaleway-sdk-go/api/block/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: shaped after the Block Storage API reference, "List volumes"
// (https://www.scaleway.com/en/developers/api/block/); no target showed this.
const blockVolumeJSON = `{
	"id": "vol-attached",
	"name": "data-1",
	"type": "sbs_5k",
	"size": 20000000000,
	"project_id": "p1",
	"created_at": "2025-03-01T08:00:00Z",
	"updated_at": "2025-03-02T09:30:00Z",
	"references": [
		{"id": "ref-1", "product_resource_type": "instance_server", "product_resource_id": "srv-1",
		 "created_at": "2025-03-01T08:05:00Z", "type": "exclusive", "status": "attached"},
		{"id": "ref-2", "product_resource_type": "instance_server", "product_resource_id": "srv-old",
		 "created_at": null, "type": "exclusive", "status": "detached"}
	],
	"parent_snapshot_id": "snap-1",
	"status": "in_use",
	"tags": ["db"],
	"zone": "fr-par-1",
	"specs": {"perf_iops": 5000, "class": "sbs"},
	"last_detached_at": null,
	"kms_key_id": "key-1"
}`

// Synthetic: a volume that was detached and is referenced by nothing, without
// specs; no target showed this.
const blockVolumeDetachedJSON = `{
	"id": "vol-free",
	"name": "old-data",
	"type": "sbs_15k",
	"size": 5000000000,
	"project_id": "p1",
	"references": [],
	"parent_snapshot_id": null,
	"status": "available",
	"zone": "nl-ams-2",
	"specs": null,
	"last_detached_at": "2025-04-10T12:00:00Z",
	"kms_key_id": null
}`

func decodeBlockVolume(t *testing.T, body string) *block.Volume {
	t.Helper()
	var v block.Volume
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	return &v
}

func TestBlockVolumeArgs(t *testing.T) {
	args := blockVolumeArgs(decodeBlockVolume(t, blockVolumeJSON))
	assert.Equal(t, "scaleway.block.volume/fr-par-1/vol-attached", args["__id"].Value)
	assert.Equal(t, "data-1", args["name"].Value)
	assert.Equal(t, "sbs_5k", args["type"].Value)
	assert.Equal(t, "sbs", args["storageClass"].Value)
	assert.Equal(t, int64(5000), args["iops"].Value)
	assert.Equal(t, int64(20000000000), args["sizeBytes"].Value)
	assert.Equal(t, "in_use", args["status"].Value)
	assert.Equal(t, "fr-par-1", args["zone"].Value)
	assert.Equal(t, []any{"db"}, args["tags"].Value)
	assert.Equal(t, time.Date(2025, 3, 1, 8, 0, 0, 0, time.UTC), *args["createdAt"].Value.(*time.Time))
	assert.Equal(t, time.Date(2025, 3, 2, 9, 30, 0, 0, time.UTC), *args["updatedAt"].Value.(*time.Time))
	assert.Nil(t, args["lastDetachedAt"].Value)
	assert.Equal(t, true, args["attached"].Value)
	assert.Equal(t, []any{
		map[string]any{
			"id": "ref-1", "productResourceType": "instance_server", "productResourceId": "srv-1",
			"type": "exclusive", "status": "attached", "createdAt": "2025-03-01T08:05:00Z",
		},
		map[string]any{
			"id": "ref-2", "productResourceType": "instance_server", "productResourceId": "srv-old",
			"type": "exclusive", "status": "detached", "createdAt": nil,
		},
	}, args["references"].Value)
}

func TestBlockVolumeArgsDetached(t *testing.T) {
	args := blockVolumeArgs(decodeBlockVolume(t, blockVolumeDetachedJSON))
	assert.Equal(t, false, args["attached"].Value)
	assert.Empty(t, args["references"].Value)
	assert.Nil(t, args["iops"].Value)
	assert.Equal(t, "", args["storageClass"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Equal(t, time.Date(2025, 4, 10, 12, 0, 0, 0, time.UTC), *args["lastDetachedAt"].Value.(*time.Time))
}

func TestBlockReferenced(t *testing.T) {
	// Synthetic: reference lists by status; no target showed this.
	ref := func(status block.ReferenceStatus, resourceID string) *block.Reference {
		return &block.Reference{Status: status, ProductResourceID: resourceID}
	}
	for _, tc := range []struct {
		name    string
		refs    []*block.Reference
		want    bool
		wantIDs []string
	}{
		{"none", nil, false, []string{}},
		{"nil entry", []*block.Reference{nil}, false, []string{}},
		{"detached only", []*block.Reference{ref(block.ReferenceStatusDetached, "a")}, false, []string{}},
		{"attaching", []*block.Reference{ref(block.ReferenceStatusAttaching, "a")}, true, []string{"a"}},
		{"detaching", []*block.Reference{ref(block.ReferenceStatusDetaching, "a")}, true, []string{"a"}},
		{"same resource twice", []*block.Reference{
			ref(block.ReferenceStatusAttached, "a"), ref(block.ReferenceStatusAttached, "b"), ref(block.ReferenceStatusAttached, "a"),
		}, true, []string{"a", "b"}},
		{"no resource id", []*block.Reference{ref(block.ReferenceStatusAttached, "")}, true, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, blockReferenced(tc.refs))
			assert.Equal(t, tc.wantIDs, blockReferencedIDs(tc.refs))
		})
	}
}

func TestBlockKeyID(t *testing.T) {
	// Synthetic: an absent key, a bare id, and an id with a leading region;
	// no target showed which form the API answers.
	plain, regional := "key-1", "fr-par/key-1"
	assert.Equal(t, "", blockKeyID(nil))
	assert.Equal(t, "key-1", blockKeyID(&plain))
	assert.Equal(t, "key-1", blockKeyID(&regional))
}

// Synthetic: shaped after the Block Storage API reference, "List all
// snapshots"; no target showed this.
const blockSnapshotJSON = `{
	"id": "snap-1",
	"name": "data-1-nightly",
	"parent_volume": {"id": "vol-attached", "name": "data-1", "type": "sbs_5k", "status": "in_use"},
	"size": 20000000000,
	"project_id": "p1",
	"created_at": "2025-03-05T02:00:00Z",
	"updated_at": "2025-03-05T02:10:00Z",
	"references": [
		{"id": "ref-9", "product_resource_type": "instance_image", "product_resource_id": "img-1",
		 "created_at": "2025-03-06T10:00:00Z", "type": "link", "status": "attached"}
	],
	"status": "in_use",
	"tags": ["nightly"],
	"zone": "fr-par-1",
	"class": "sbs",
	"public": true,
	"kms_key_id": null
}`

func decodeBlockSnapshot(t *testing.T, body string) *block.Snapshot {
	t.Helper()
	var s block.Snapshot
	require.NoError(t, json.Unmarshal([]byte(body), &s))
	return &s
}

func TestBlockSnapshotArgs(t *testing.T) {
	args := blockSnapshotArgs(decodeBlockSnapshot(t, blockSnapshotJSON))
	assert.Equal(t, "scaleway.block.snapshot/fr-par-1/snap-1", args["__id"].Value)
	assert.Equal(t, "data-1-nightly", args["name"].Value)
	assert.Equal(t, int64(20000000000), args["sizeBytes"].Value)
	assert.Equal(t, "in_use", args["status"].Value)
	assert.Equal(t, "sbs", args["storageClass"].Value)
	assert.Equal(t, true, args["public"].Value)
	assert.Equal(t, []any{"nightly"}, args["tags"].Value)
	assert.Equal(t, time.Date(2025, 3, 5, 2, 0, 0, 0, time.UTC), *args["createdAt"].Value.(*time.Time))
	assert.Equal(t, time.Date(2025, 3, 5, 2, 10, 0, 0, time.UTC), *args["updatedAt"].Value.(*time.Time))
	refs := args["references"].Value.([]any)
	require.Len(t, refs, 1)
	assert.Equal(t, "instance_image", refs[0].(map[string]any)["productResourceType"])

	// Synthetic: a private snapshot reads false, not null.
	private := blockSnapshotArgs(decodeBlockSnapshot(t, `{"id":"snap-2","zone":"fr-par-1","public":false}`))
	assert.Equal(t, false, private["public"].Value)
	assert.Empty(t, private["references"].Value)
}

// Synthetic: two volumes, two snapshots and one server, wired the way the
// listers wire them; no target showed this.
func TestBlockCrossReferences(t *testing.T) {
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)

	newVolume := func(body string) *mqlScalewayBlockVolume {
		v := decodeBlockVolume(t, body)
		res, err := CreateResource(runtime, "scaleway.block.volume", blockVolumeArgs(v))
		require.NoError(t, err)
		mv := res.(*mqlScalewayBlockVolume)
		mv.cacheParentSnapshotID = strPtr(v.ParentSnapshotID)
		mv.cacheReferencedIDs = blockReferencedIDs(v.References)
		return mv
	}
	newSnapshot := func(body string) *mqlScalewayBlockSnapshot {
		s := decodeBlockSnapshot(t, body)
		res, err := CreateResource(runtime, "scaleway.block.snapshot", blockSnapshotArgs(s))
		require.NoError(t, err)
		ms := res.(*mqlScalewayBlockSnapshot)
		if s.ParentVolume != nil {
			ms.cacheParentVolumeID = s.ParentVolume.ID
		}
		return ms
	}
	newServer := func(id string, volumeIDs ...string) *mqlScalewayInstanceServer {
		res, err := CreateResource(runtime, "scaleway.instance.server", map[string]*llx.RawData{
			"__id": llx.StringData("scaleway.instance.server/fr-par-1/" + id),
			"id":   llx.StringData(id),
		})
		require.NoError(t, err)
		srv := res.(*mqlScalewayInstanceServer)
		srv.cacheVolumeIDs = volumeIDs
		return srv
	}

	attached, free := newVolume(blockVolumeJSON), newVolume(blockVolumeDetachedJSON)
	snap := newSnapshot(blockSnapshotJSON)
	orphan := newSnapshot(`{"id":"snap-orphan","zone":"fr-par-1","parent_volume":null}`)
	srv := newServer("srv-1", "vol-local", "vol-attached")
	other := newServer("srv-2")

	rt.BlockVolumes = plugin.TValue[[]any]{Data: []any{attached, free}, State: plugin.StateIsSet}
	rt.BlockSnapshots = plugin.TValue[[]any]{Data: []any{snap, orphan}, State: plugin.StateIsSet}
	rt.InstanceServers = plugin.TValue[[]any]{Data: []any{other, srv}, State: plugin.StateIsSet}

	// The detached reference to srv-old and the server that is not listed are left out.
	servers, err := attached.servers()
	require.NoError(t, err)
	assert.Equal(t, []any{srv}, servers)
	servers, err = free.servers()
	require.NoError(t, err)
	assert.Empty(t, servers)

	// A server's volume ids name Instance volumes too; only Block Storage ones resolve.
	vols, err := srv.blockVolumes()
	require.NoError(t, err)
	assert.Equal(t, []any{attached}, vols)
	vols, err = other.blockVolumes()
	require.NoError(t, err)
	assert.Empty(t, vols)

	snaps, err := attached.snapshots()
	require.NoError(t, err)
	assert.Equal(t, []any{snap}, snaps)
	snaps, err = free.snapshots()
	require.NoError(t, err)
	assert.Empty(t, snaps)

	parent, err := attached.parentSnapshot()
	require.NoError(t, err)
	assert.Same(t, snap, parent)
	parent, err = free.parentSnapshot()
	require.NoError(t, err)
	assert.Nil(t, parent)
	assert.True(t, free.ParentSnapshot.State&plugin.StateIsNull != 0)

	vol, err := snap.parentVolume()
	require.NoError(t, err)
	assert.Same(t, attached, vol)
	vol, err = orphan.parentVolume()
	require.NoError(t, err)
	assert.Nil(t, vol)
	assert.True(t, orphan.ParentVolume.State&plugin.StateIsNull != 0)

	// A volume without a key reads null without listing keys.
	key, err := free.key()
	require.NoError(t, err)
	assert.Nil(t, key)
	assert.True(t, free.Key.State&plugin.StateIsNull != 0)
}

// Synthetic: a snapshot whose parent volume is named but not listed (deleted
// between the two listings, or outside the zones filter) reads null.
func TestBlockSnapshotParentVolumeNotListed(t *testing.T) {
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)
	rt.BlockVolumes = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}

	res, err := CreateResource(runtime, "scaleway.block.snapshot", blockSnapshotArgs(decodeBlockSnapshot(t, blockSnapshotJSON)))
	require.NoError(t, err)
	snap := res.(*mqlScalewayBlockSnapshot)
	snap.cacheParentVolumeID = "vol-attached"

	vol, err := snap.parentVolume()
	require.NoError(t, err)
	assert.Nil(t, vol)
	assert.True(t, snap.ParentVolume.State&plugin.StateIsNull != 0)
}

// Synthetic: a key that is named but not listed is an error, not a null.
func TestBlockKeyNotListed(t *testing.T) {
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)
	rt.KeyManagerKeys = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}

	res, err := CreateResource(runtime, "scaleway.block.volume", blockVolumeArgs(decodeBlockVolume(t, blockVolumeJSON)))
	require.NoError(t, err)
	vol := res.(*mqlScalewayBlockVolume)
	vol.cacheKeyID = "key-1"

	_, err = vol.key()
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_FOUND, llx.KindOf(err))
}
