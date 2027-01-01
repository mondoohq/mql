// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListDatabaseInstanceBackups(t *testing.T) {
	// Synthetic: no Trove target was available. The attribute names follow
	// BackupView in Trove's source (trove/backup/views.py) and the page link
	// follows SimplePaginatedDataView (trove/common/pagination.py), which puts
	// the next link under `links`. The values and the split into two pages are
	// made up. The storage location that Trove also reports is left out.
	const first = `{
	  "backups": [
	    {"id": "bk-full", "name": "nightly", "description": "full backup", "instance_id": "db-1",
	     "created": "2026-03-01T02:00:00", "updated": "2026-03-01T02:07:30", "size": 0.14,
	     "status": "COMPLETED", "parent_id": null, "project_id": "p1",
	     "datastore": {"type": "mysql", "version": "8.0", "version_id": "dsv-1"}},
	    {"id": "bk-incr", "name": "hourly", "description": null, "instance_id": "db-1",
	     "created": "2026-03-01T03:00:00", "updated": "2026-03-01T03:01:00", "size": 0.02,
	     "status": "COMPLETED", "parent_id": "bk-full", "project_id": "p1",
	     "datastore": {"type": "mysql", "version": "8.0", "version_id": "dsv-1"}}
	  ],
	  "links": [{"rel": "next", "href": "%s/instances/db-1/backups?marker=bk-incr"}]
	}`
	const second = `{
	  "backups": [
	    {"id": "bk-new", "name": "running", "description": null, "instance_id": "db-1",
	     "created": "2026-03-01T04:00:00", "updated": null, "size": null,
	     "status": "BUILDING", "parent_id": null, "project_id": "p1"}
	  ]
	}`
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/instances/db-1/backups", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("marker") == "" {
			_, _ = fmt.Fprintf(w, first, srv.URL)
			return
		}
		_, _ = w.Write([]byte(second))
	}))
	defer srv.Close()
	client := &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{}, Endpoint: srv.URL + "/"}

	backups, err := listDatabaseInstanceBackups(client, "db-1")
	require.NoError(t, err)
	require.Len(t, backups, 3, "the backup on the second page must be read too")

	full := backups[0]
	assert.Equal(t, "bk-full", full.ID)
	assert.Equal(t, "nightly", full.Name)
	assert.Equal(t, "full backup", full.Description)
	assert.Equal(t, "COMPLETED", full.Status)
	assert.Equal(t, "db-1", full.InstanceID)
	require.NotNil(t, full.Size)
	assert.InDelta(t, 0.14, *full.Size, 1e-9)
	assert.Equal(t, time.Date(2026, 3, 1, 2, 0, 0, 0, time.UTC), time.Time(full.Created))
	assert.Equal(t, time.Date(2026, 3, 1, 2, 7, 30, 0, time.UTC), time.Time(full.Updated))
	assert.Equal(t, "mysql", full.Datastore.Type)
	assert.Equal(t, "8.0", full.Datastore.Version)
	assert.Empty(t, full.ParentID)
	assert.False(t, full.incremental())

	incr := backups[1]
	assert.Equal(t, "bk-full", incr.ParentID)
	assert.True(t, incr.incremental())
	assert.Empty(t, incr.Description, "a null description reads as empty")

	building := backups[2]
	assert.Equal(t, "BUILDING", building.Status)
	assert.Nil(t, building.Size, "an unsaved backup has no size, not 0")
	assert.Nil(t, timePtr(time.Time(building.Updated)), "an absent timestamp is null, not year 1")
	assert.Empty(t, building.Datastore.Type)
}

func TestListDatabaseInstanceBackupsRefusal(t *testing.T) {
	// Synthetic: Trove answers 403 for a caller its policy refuses
	// (trove/common/wsgi.py); no target showed this.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	client := &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{}, Endpoint: srv.URL + "/"}

	backups, err := listDatabaseInstanceBackups(client, "db-1")
	require.Error(t, err)
	assert.Nil(t, backups)
	assert.True(t, gophercloud.ResponseCodeIs(err, http.StatusForbidden), "the status must survive for classification: %v", err)
}
