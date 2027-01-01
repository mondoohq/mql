// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func imageIDs(images []*hcloud.Image) []int64 {
	out := []int64{}
	for _, img := range images {
		out = append(out, img.ID)
	}
	return out
}

// Synthetic: a project image list mixing every image type; no target showed
// this. Server 5 owns backups 10 and 11 and is the origin of snapshot 20.
func mixedImages() []*hcloud.Image {
	day := func(d int) time.Time { return time.Date(2026, 3, d, 2, 0, 0, 0, time.UTC) }
	return []*hcloud.Image{
		{ID: 1, Type: hcloud.ImageTypeSystem, Status: hcloud.ImageStatusAvailable, Created: day(1)},
		{ID: 10, Type: hcloud.ImageTypeBackup, Status: hcloud.ImageStatusAvailable, Created: day(3), BoundTo: &hcloud.Server{ID: 5}, CreatedFrom: &hcloud.Server{ID: 5}},
		{ID: 11, Type: hcloud.ImageTypeBackup, Status: hcloud.ImageStatusAvailable, Created: day(4), BoundTo: &hcloud.Server{ID: 5}, CreatedFrom: &hcloud.Server{ID: 5}},
		{ID: 12, Type: hcloud.ImageTypeBackup, Status: hcloud.ImageStatusAvailable, Created: day(9), BoundTo: &hcloud.Server{ID: 6}, CreatedFrom: &hcloud.Server{ID: 6}},
		{ID: 20, Type: hcloud.ImageTypeSnapshot, Status: hcloud.ImageStatusAvailable, Created: day(8), CreatedFrom: &hcloud.Server{ID: 5}},
		{ID: 21, Type: hcloud.ImageTypeSnapshot, Status: hcloud.ImageStatusAvailable, Created: day(8), CreatedFrom: &hcloud.Server{ID: 6}},
		// A snapshot whose origin the API no longer reports.
		{ID: 22, Type: hcloud.ImageTypeSnapshot, Status: hcloud.ImageStatusAvailable, Created: day(8)},
		nil,
	}
}

func TestServerBackups(t *testing.T) {
	// Synthetic: only backups bound to the server count, not its snapshots
	// and not another server's backups; no target showed this.
	assert.Equal(t, []int64{10, 11}, imageIDs(serverBackups(mixedImages(), 5)))
	assert.Equal(t, []int64{12}, imageIDs(serverBackups(mixedImages(), 6)))
	// Synthetic: a server with no backup; no target showed this.
	assert.Empty(t, serverBackups(mixedImages(), 7))
	// Synthetic: server id 0 must not collect images with no binding.
	assert.Empty(t, serverBackups(mixedImages(), 0))
}

func TestServerSnapshots(t *testing.T) {
	// Synthetic: only snapshots taken from the server count, not the backups
	// that also name it as origin; no target showed this.
	assert.Equal(t, []int64{20}, imageIDs(serverSnapshots(mixedImages(), 5)))
	assert.Equal(t, []int64{21}, imageIDs(serverSnapshots(mixedImages(), 6)))
	// Synthetic: a server with no snapshot, and one whose id is 0, match
	// nothing, including the snapshot without an origin.
	assert.Empty(t, serverSnapshots(mixedImages(), 7))
	assert.Empty(t, serverSnapshots(mixedImages(), 0))
}

func TestLatestAvailableImageTime(t *testing.T) {
	older := time.Date(2026, 3, 3, 2, 0, 0, 0, time.UTC)
	newer := time.Date(2026, 3, 4, 2, 0, 0, 0, time.UTC)
	newest := time.Date(2026, 3, 5, 2, 0, 0, 0, time.UTC)

	// Synthetic: the newest finished image wins whatever the list order; no
	// target showed this.
	got := latestAvailableImageTime([]*hcloud.Image{
		{Status: hcloud.ImageStatusAvailable, Created: newer},
		{Status: hcloud.ImageStatusAvailable, Created: older},
	})
	require.NotNil(t, got)
	assert.True(t, got.Equal(newer))

	// Synthetic: a backup still being created is not a restore point, so the
	// previous finished one is reported; no target showed this.
	got = latestAvailableImageTime([]*hcloud.Image{
		{Status: hcloud.ImageStatusAvailable, Created: older},
		{Status: hcloud.ImageStatusCreating, Created: newest},
		nil,
	})
	require.NotNil(t, got)
	assert.True(t, got.Equal(older))

	// Synthetic: no backup, only an unfinished one, or one without a creation
	// time all read null, never year 1; no target showed this.
	assert.Nil(t, latestAvailableImageTime(nil))
	assert.Nil(t, latestAvailableImageTime([]*hcloud.Image{{Status: hcloud.ImageStatusCreating, Created: newest}}))
	assert.Nil(t, latestAvailableImageTime([]*hcloud.Image{{Status: hcloud.ImageStatusAvailable}}))
}

// Synthetic: an images API response in the documented shape, covering the
// bound_to and created_from decoding the edges rely on; no target showed this.
const serverImagesBody = `{"images":[
 {"id":1,"type":"system","status":"available","name":"ubuntu-24.04","created":"2026-03-01T02:00:00+00:00","bound_to":null,"created_from":null,"protection":{"delete":false},"labels":{}},
 {"id":10,"type":"backup","status":"available","created":"2026-03-03T02:00:00+00:00","bound_to":5,"created_from":{"id":5,"name":"web"},"protection":{"delete":false},"labels":{}},
 {"id":11,"type":"backup","status":"creating","created":"2026-03-04T02:00:00+00:00","bound_to":5,"created_from":{"id":5,"name":"web"},"protection":{"delete":false},"labels":{}},
 {"id":20,"type":"snapshot","status":"available","created":"2026-02-01T02:00:00+00:00","bound_to":null,"created_from":{"id":5,"name":"web"},"protection":{"delete":false},"labels":{}},
 {"id":21,"type":"snapshot","status":"available","created":"2026-02-02T02:00:00+00:00","bound_to":null,"created_from":{"id":6,"name":"db"},"protection":{"delete":false},"labels":{}}
],"meta":{"pagination":{"page":1,"per_page":50,"previous_page":null,"next_page":null,"last_page":1,"total_entries":5}}}`

func resourceImageIDs(t *testing.T, list []any) []int64 {
	t.Helper()
	out := []int64{}
	for _, r := range list {
		out = append(out, r.(*mqlHetznerImage).Id.Data)
	}
	return out
}

func TestServerBackupEdgesShareOneImageList(t *testing.T) {
	var lists atomic.Int32
	runtime := initRuntime(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		lists.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(serverImagesBody))
	})

	web, err := newMqlHetznerServer(runtime, &hcloud.Server{ID: 5, Name: "web"})
	require.NoError(t, err)
	db, err := newMqlHetznerServer(runtime, &hcloud.Server{ID: 6, Name: "db"})
	require.NoError(t, err)

	backups, err := web.backups()
	require.NoError(t, err)
	assert.Equal(t, []int64{10, 11}, resourceImageIDs(t, backups))

	snapshots, err := web.snapshots()
	require.NoError(t, err)
	assert.Equal(t, []int64{20}, resourceImageIDs(t, snapshots))

	// Backup 11 is newer but still being created.
	last, err := web.lastBackupAt()
	require.NoError(t, err)
	require.NotNil(t, last)
	assert.True(t, last.Equal(time.Date(2026, 3, 3, 2, 0, 0, 0, time.UTC)))

	// The second server has a snapshot and no backup: an empty list and a
	// null time.
	backups, err = db.backups()
	require.NoError(t, err)
	assert.Empty(t, backups)
	snapshots, err = db.snapshots()
	require.NoError(t, err)
	assert.Equal(t, []int64{21}, resourceImageIDs(t, snapshots))
	last, err = db.lastBackupAt()
	require.NoError(t, err)
	assert.Nil(t, last)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, db.LastBackupAt.State)

	// Six edges over two servers, and the project image list as well, cost
	// one list call.
	h, err := hetznerNamespace(runtime)
	require.NoError(t, err)
	all, err := h.images()
	require.NoError(t, err)
	assert.Len(t, all, 5)
	assert.Equal(t, int32(1), lists.Load())
}

// Synthetic: a token refused on the image list. The refusal must surface on
// every edge; an empty list or a null time would read as "no backup exists".
func TestServerBackupEdgesPropagateARefusal(t *testing.T) {
	runtime := initRuntime(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"forbidden","message":"insufficient permissions"}}`))
	})
	web, err := newMqlHetznerServer(runtime, &hcloud.Server{ID: 5, Name: "web"})
	require.NoError(t, err)

	backups, err := web.backups()
	require.Error(t, err)
	assert.Nil(t, backups)
	snapshots, err := web.snapshots()
	require.Error(t, err)
	assert.Nil(t, snapshots)
	last, err := web.lastBackupAt()
	require.Error(t, err)
	assert.Nil(t, last)
	assert.Zero(t, web.LastBackupAt.State&plugin.StateIsNull)
}
