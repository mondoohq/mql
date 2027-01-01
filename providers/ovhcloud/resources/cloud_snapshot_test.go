// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// snapshotRoutes adds volume snapshots, volume backups and instance snapshots
// to computeRoutes, whose volumes are v-boot and v-data in GRA11 and v-spare
// in SBG5. v-data has two snapshots and one backup, v-boot one backup, and
// v-spare neither. One snapshot and one backup name v-gone, a volume that was
// deleted since. GRA has no volume backup route and answers 404.
// Synthetic: from https://eu.api.ovh.com/1.0/cloud.json (cloud.volume.Snapshot,
// cloud.volumeBackup.VolumeBackup, and cloud.image.Image for the instance
// snapshots); no target showed this.
func snapshotRoutes() map[string]apiRoute {
	r := computeRoutes()
	p := "/cloud/project/" + testProject
	r[p+"/volume/snapshot"] = ok(`[
		{"id":"s-1","name":"data-monday","description":"weekly","region":"GRA11","status":"available","size":200,
		 "volumeId":"v-data","planCode":"volume.snapshot.consumption","creationDate":"2024-05-06T01:00:00+02:00"},
		{"id":"s-2","name":"data-tuesday","description":"","region":"GRA11","status":"creating","size":200,
		 "volumeId":"v-data","planCode":null,"creationDate":"2024-05-07T01:00:00+02:00"},
		{"id":"s-3","name":"orphan","description":"","region":"SBG5","status":"error_deleting","size":10,
		 "volumeId":"v-gone","creationDate":null}]`)
	r[p+"/region/GRA11/volumeBackup"] = ok(`[
		{"id":"b-1","name":"data-backup","region":"GRA11","status":"ok","size":180,"volumeId":"v-data","creationDate":"2024-05-08T02:00:00Z"},
		{"id":"b-2","name":"boot-backup","status":"restoring","size":50,"volumeId":"v-boot","creationDate":"2024-05-09T02:00:00Z"}]`)
	r[p+"/region/SBG5/volumeBackup"] = ok(`[
		{"id":"b-1","name":"old-backup","region":"SBG5","status":"error","size":0,"volumeId":"v-gone","creationDate":"2023-01-01T00:00:00Z"}]`)
	r[p+"/snapshot"] = ok(`[
		{"id":"img-snap","name":"web-1-before-upgrade","region":"GRA11","type":"linux","visibility":"private","status":"active","user":"ubuntu",
		 "minDisk":50,"minRam":0,"flavorType":null,"tags":null,"size":12.5,"planCode":"snapshot.consumption","creationDate":"2024-06-01T10:00:00+02:00"},
		{"id":"img-snap","name":"web-1-copy","region":"SBG5","type":"linux","visibility":"private","status":"queued","user":"ubuntu",
		 "minDisk":50,"minRam":0,"size":0,"creationDate":null}]`)
	return r
}

func volumeByName(t *testing.T, p *mqlOvhcloudCloudProject, name string) *mqlOvhcloudCloudProjectVolume {
	t.Helper()
	vols := p.GetVolumes()
	require.NoError(t, vols.Error)
	for _, x := range vols.Data {
		if v := x.(*mqlOvhcloudCloudProjectVolume); v.Name.Data == name {
			return v
		}
	}
	require.FailNow(t, "no volume named "+name)
	return nil
}

func TestVolumeSnapshots(t *testing.T) {
	runtime, api := newTestRuntime(t, snapshotRoutes())
	p := newProject(t, runtime)
	snaps := p.GetVolumeSnapshots()
	require.NoError(t, snaps.Error)
	require.Len(t, snaps.Data, 3)

	monday := snaps.Data[0].(*mqlOvhcloudCloudProjectVolumeSnapshot)
	assert.Equal(t, "s-1", monday.Id.Data)
	assert.Equal(t, "data-monday", monday.Name.Data)
	assert.Equal(t, "weekly", monday.Description.Data)
	assert.Equal(t, "GRA11", monday.Region.Data)
	assert.Equal(t, "available", monday.Status.Data)
	assert.Equal(t, int64(200), monday.SizeGb.Data)
	require.NotNil(t, monday.CreatedAt.Data)
	assert.True(t, monday.CreatedAt.Data.Equal(time.Date(2024, 5, 5, 23, 0, 0, 0, time.UTC)))

	vol := monday.GetVolume()
	require.NoError(t, vol.Error)
	require.NotNil(t, vol.Data)
	assert.Equal(t, "web-data", vol.Data.Name.Data)

	// The volume of the third snapshot was deleted: null, and no time for a
	// null creationDate.
	orphan := snaps.Data[2].(*mqlOvhcloudCloudProjectVolumeSnapshot)
	require.NoError(t, orphan.GetVolume().Error)
	assert.True(t, orphan.Volume.IsNull())
	assert.Nil(t, orphan.CreatedAt.Data)

	// The reverse edge, in the order of the snapshot list.
	data := volumeByName(t, p, "web-data").GetSnapshots()
	require.NoError(t, data.Error)
	require.Len(t, data.Data, 2)
	assert.Equal(t, "s-1", data.Data[0].(*mqlOvhcloudCloudProjectVolumeSnapshot).Id.Data)
	assert.Equal(t, "s-2", data.Data[1].(*mqlOvhcloudCloudProjectVolumeSnapshot).Id.Data)
	for _, name := range []string{"web-boot", "spare"} {
		none := volumeByName(t, p, name).GetSnapshots()
		require.NoError(t, none.Error)
		assert.Empty(t, none.Data, name)
	}

	// Every reference resolved through one read of each list.
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/volume/snapshot"))
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/volume"))
}

func TestVolumeSnapshotsRefused(t *testing.T) {
	// Synthetic: a consumer key without the snapshot route. The refusal is an
	// error on the list and on a volume's snapshots, never "no snapshot". No
	// target showed this.
	routes := snapshotRoutes()
	routes["/cloud/project/"+testProject+"/volume/snapshot"] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	runtime, _ := newTestRuntime(t, routes)
	p := newProject(t, runtime)
	assert.ErrorIs(t, p.GetVolumeSnapshots().Error, llx.ErrForbidden)
	assert.ErrorIs(t, volumeByName(t, p, "web-data").GetSnapshots().Error, llx.ErrForbidden)
}

func TestVolumeBackups(t *testing.T) {
	runtime, api := newTestRuntime(t, snapshotRoutes())
	p := newProject(t, runtime)
	backups := p.GetVolumeBackups()
	require.NoError(t, backups.Error)
	require.Len(t, backups.Data, 3, "GRA answers 404 and is left out; b-1 exists in two regions")

	data := backups.Data[0].(*mqlOvhcloudCloudProjectVolumeBackup)
	assert.Equal(t, "b-1", data.Id.Data)
	assert.Equal(t, "data-backup", data.Name.Data)
	assert.Equal(t, "GRA11", data.Region.Data)
	assert.Equal(t, "ok", data.Status.Data)
	assert.Equal(t, int64(180), data.SizeGb.Data)
	require.NotNil(t, data.CreatedAt.Data)
	assert.True(t, data.CreatedAt.Data.Equal(time.Date(2024, 5, 8, 2, 0, 0, 0, time.UTC)))
	vol := data.GetVolume()
	require.NoError(t, vol.Error)
	require.NotNil(t, vol.Data)
	assert.Equal(t, "web-data", vol.Data.Name.Data)

	// A record without a region takes the region it was listed in.
	boot := backups.Data[1].(*mqlOvhcloudCloudProjectVolumeBackup)
	assert.Equal(t, "GRA11", boot.Region.Data)

	// The same backup id in another region is another backup, and its volume
	// was deleted.
	old := backups.Data[2].(*mqlOvhcloudCloudProjectVolumeBackup)
	assert.Equal(t, "old-backup", old.Name.Data)
	assert.Equal(t, "SBG5", old.Region.Data)
	require.NoError(t, old.GetVolume().Error)
	assert.True(t, old.Volume.IsNull())

	got := volumeByName(t, p, "web-data").GetBackups()
	require.NoError(t, got.Error)
	require.Len(t, got.Data, 1)
	assert.Equal(t, "data-backup", got.Data[0].(*mqlOvhcloudCloudProjectVolumeBackup).Name.Data)
	none := volumeByName(t, p, "spare").GetBackups()
	require.NoError(t, none.Error)
	assert.Empty(t, none.Data)

	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/region/GRA11/volumeBackup"))
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/volume"))
}

func TestVolumeBackupsPartialRegions(t *testing.T) {
	// Synthetic: regions that refuse or fail the volume backup route; no
	// target showed this.
	path := func(region string) string {
		return "/cloud/project/" + testProject + "/region/" + region + "/volumeBackup"
	}
	forbidden := status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)

	t.Run("one region refuses, another answers", func(t *testing.T) {
		routes := snapshotRoutes()
		routes[path("SBG5")] = forbidden
		runtime, _ := newTestRuntime(t, routes)
		p := newProject(t, runtime)
		backups := p.GetVolumeBackups()
		require.NoError(t, backups.Error)
		assert.Len(t, backups.Data, 2, "the backups of GRA11 are kept")

		// A volume of the refused region cannot say it has no backup; a
		// volume of a region that answered still can.
		assert.ErrorIs(t, volumeByName(t, p, "spare").GetBackups().Error, llx.ErrForbidden)
		got := volumeByName(t, p, "web-boot").GetBackups()
		require.NoError(t, got.Error)
		assert.Len(t, got.Data, 1)
	})

	t.Run("every region with the service refuses", func(t *testing.T) {
		routes := snapshotRoutes()
		routes[path("GRA11")] = forbidden
		routes[path("SBG5")] = forbidden
		runtime, _ := newTestRuntime(t, routes)
		backups := newProject(t, runtime).GetVolumeBackups()
		assert.ErrorIs(t, backups.Error, llx.ErrForbidden, "an empty list would claim there are no backups")
	})

	t.Run("no region offers the service", func(t *testing.T) {
		routes := snapshotRoutes()
		routes[path("GRA11")] = status(400, `{"class":"Client::BadRequest","message":"Volume backup is not available in region GRA11"}`)
		delete(routes, path("SBG5"))
		runtime, _ := newTestRuntime(t, routes)
		p := newProject(t, runtime)
		backups := p.GetVolumeBackups()
		require.NoError(t, backups.Error)
		assert.Empty(t, backups.Data)
		got := volumeByName(t, p, "web-data").GetBackups()
		require.NoError(t, got.Error)
		assert.Empty(t, got.Data)
	})

	t.Run("a failed region fails the list", func(t *testing.T) {
		routes := snapshotRoutes()
		routes[path("SBG5")] = status(401, `{"class":"Client::Unauthorized","message":"expired"}`)
		runtime, _ := newTestRuntime(t, routes)
		backups := newProject(t, runtime).GetVolumeBackups()
		assert.ErrorIs(t, backups.Error, llx.ErrUnauthenticated)
	})
}

func TestInstanceSnapshots(t *testing.T) {
	runtime, _ := newTestRuntime(t, snapshotRoutes())
	snaps := newProject(t, runtime).GetInstanceSnapshots()
	require.NoError(t, snaps.Error)
	require.Len(t, snaps.Data, 2, "the same image id in two regions is two snapshots")

	first := snaps.Data[0].(*mqlOvhcloudCloudProjectInstanceSnapshot)
	assert.Equal(t, "img-snap", first.Id.Data)
	assert.Equal(t, "web-1-before-upgrade", first.Name.Data)
	assert.Equal(t, "GRA11", first.Region.Data)
	assert.Equal(t, "private", first.Visibility.Data)
	assert.Equal(t, "active", first.Status.Data)
	assert.Equal(t, 12.5, first.SizeGb.Data)
	assert.Equal(t, int64(50), first.MinDiskGb.Data)
	require.NotNil(t, first.CreatedAt.Data)
	assert.True(t, first.CreatedAt.Data.Equal(time.Date(2024, 6, 1, 8, 0, 0, 0, time.UTC)))

	second := snaps.Data[1].(*mqlOvhcloudCloudProjectInstanceSnapshot)
	assert.Equal(t, "web-1-copy", second.Name.Data)
	assert.Equal(t, "SBG5", second.Region.Data)
	assert.Equal(t, "queued", second.Status.Data)
	assert.Nil(t, second.CreatedAt.Data)
}

func TestInstanceSnapshotsRefused(t *testing.T) {
	// Synthetic: a consumer key without the snapshot route; no target showed this.
	routes := snapshotRoutes()
	routes["/cloud/project/"+testProject+"/snapshot"] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	runtime, _ := newTestRuntime(t, routes)
	assert.ErrorIs(t, newProject(t, runtime).GetInstanceSnapshots().Error, llx.ErrForbidden)
}

func TestGroupByKey(t *testing.T) {
	// Synthetic: plain values; no target showed this.
	got := groupByKey([]any{"a1", "b1", "", "a2"}, func(x any) string {
		s := x.(string)
		if s == "" {
			return ""
		}
		return s[:1]
	})
	assert.Equal(t, map[string][]any{"a": {"a1", "a2"}, "b": {"b1"}}, got)
}
