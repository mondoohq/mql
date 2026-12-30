// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// snapshotListBody renders the snapshots with the given numbers as a Manila
// snapshot list answer.
func snapshotListBody(numbers ...int) []byte {
	items := make([]map[string]any, 0, len(numbers))
	for _, n := range numbers {
		items = append(items, map[string]any{
			"id":         fmt.Sprintf("snapshot-%d", n),
			"name":       fmt.Sprintf("nightly-%d", n),
			"share_id":   "share-1",
			"project_id": "project-a",
			"status":     "available",
		})
	}
	body, _ := json.Marshal(map[string]any{"snapshots": items})
	return body
}

func TestListShareSnapshots(t *testing.T) {
	// Synthetic: no cloud was read. The keys are the ones gophercloud's
	// Snapshot decodes. The cloud here answers with at most two snapshots per
	// request while three are asked for, which is the case where an offset
	// that moves on by the asked limit skips snapshots.
	const total, serverCap = 5, 2
	var offsets []string
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/snapshots/detail", r.URL.Path)
		assert.Equal(t, "3", r.URL.Query().Get("limit"))
		offsets = append(offsets, r.URL.Query().Get("offset"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		var numbers []int
		for n := offset; n < total && len(numbers) < serverCap; n++ {
			numbers = append(numbers, n)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(snapshotListBody(numbers...))
	})

	items, err := listShareSnapshots(client, 3)
	require.NoError(t, err)
	ids := make([]string, 0, len(items))
	for _, s := range items {
		ids = append(ids, s.ID)
	}
	assert.Equal(t, []string{"snapshot-0", "snapshot-1", "snapshot-2", "snapshot-3", "snapshot-4"}, ids,
		"every snapshot once, also when the cloud answers with fewer than asked for")
	assert.Equal(t, []string{"", "2", "4", "5"}, offsets, "the offset moves on by what came back")
}

func TestListShareSnapshotsRecord(t *testing.T) {
	// Synthetic: no cloud was read. One snapshot with every key gophercloud's
	// Snapshot decodes, and one without a creation time.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("offset") != "" {
			_, _ = w.Write([]byte(`{"snapshots": []}`))
			return
		}
		_, _ = w.Write([]byte(`{"snapshots": [
			{"id": "snapshot-full", "name": "before-upgrade", "description": "taken before the upgrade",
			 "share_id": "share-1", "share_proto": "NFS", "share_size": 20, "size": 5,
			 "status": "available", "project_id": "project-a",
			 "created_at": "2026-03-04T05:06:07.000000"},
			{"id": "snapshot-undated", "share_id": "share-2", "status": "creating"}
		]}`))
	})

	items, err := listShareSnapshots(client, 10)
	require.NoError(t, err)
	require.Len(t, items, 2)

	full := items[0]
	assert.Equal(t, "snapshot-full", full.ID)
	assert.Equal(t, "before-upgrade", full.Name)
	assert.Equal(t, "taken before the upgrade", full.Description)
	assert.Equal(t, "share-1", full.ShareID)
	assert.Equal(t, "NFS", full.ShareProto)
	assert.Equal(t, 20, full.ShareSize, "the size of the share, not of the snapshot")
	assert.Equal(t, 5, full.Size)
	assert.Equal(t, "available", full.Status)
	assert.Equal(t, "project-a", full.ProjectID)
	assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), full.CreatedAt)

	assert.Nil(t, timePtr(items[1].CreatedAt), "an absent creation time is null, not year 1")
}

func TestListShareSnapshotsIgnoredOffset(t *testing.T) {
	// Synthetic: a cloud that ignores the offset and answers every request
	// with the same snapshots. The walk must end.
	requests := 0
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests > 5 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(snapshotListBody(0, 1))
	})

	items, err := listShareSnapshots(client, 2)
	require.NoError(t, err)
	assert.Len(t, items, 2, "a repeated page adds no snapshot twice")
	assert.Equal(t, 2, requests, "the walk ends on the first page that brings nothing new")
}

func TestListShareSnapshotsEmpty(t *testing.T) {
	// Synthetic: a project without share snapshots.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"snapshots": []}`))
	})

	items, err := listShareSnapshots(client, 10)
	require.NoError(t, err)
	assert.Empty(t, items)
}

func TestListShareSnapshotsErrors(t *testing.T) {
	// Synthetic: no cloud was read. 406 stands for a Manila below the
	// microversion the connection asks for and reads as no snapshots, as in
	// the other Manila lists. A refusal or a failure is an error.
	tests := []struct {
		status int
		empty  bool
		kind   llx.ErrorKind
	}{
		{http.StatusNotAcceptable, true, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusForbidden, false, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusUnauthorized, false, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusInternalServerError, false, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			})

			items, err := listShareSnapshots(client, 10)
			if tt.empty {
				require.NoError(t, err)
				assert.Empty(t, items)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
		})
	}
}

func testShareSnapshot(id, shareID string) *mqlOpenstackSharedfilesystemSnapshot {
	s := &mqlOpenstackSharedfilesystemSnapshot{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	s.cacheShareID = shareID
	return s
}

func TestListedShareSnapshot(t *testing.T) {
	// Synthetic: a snapshot list of three, with one id a prefix of another.
	wanted := testShareSnapshot("snapshot-2", "share-1")
	list := []any{testShareSnapshot("snapshot-1", "share-1"), wanted, testShareSnapshot("snapshot-22", "share-1")}

	assert.Same(t, wanted, listedShareSnapshot(list, "snapshot-2"))
	assert.Nil(t, listedShareSnapshot(list, "snapshot-3"), "a snapshot that is gone is not resolved")
	assert.Nil(t, listedShareSnapshot(nil, "snapshot-2"))
}

func TestSnapshotsOfShare(t *testing.T) {
	// Synthetic: three snapshots over two shares.
	first := testShareSnapshot("snapshot-1", "share-1")
	second := testShareSnapshot("snapshot-2", "share-2")
	third := testShareSnapshot("snapshot-3", "share-1")
	list := []any{first, second, third}

	assert.Equal(t, []any{first, third}, snapshotsOfShare(list, "share-1"))
	got := snapshotsOfShare(list, "share-3")
	assert.NotNil(t, got, "a share without snapshots is an empty list, not null")
	assert.Empty(t, got)
}
