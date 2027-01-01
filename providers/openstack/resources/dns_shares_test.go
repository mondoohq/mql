// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2/openstack/dns/v2/zones"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestListZoneShares(t *testing.T) {
	// Synthetic: no cloud was read. The first share is the sample of the
	// Designate API reference; the second share and the split into two pages
	// are made up to cover the page links.
	const first = `{
	  "shared_zones": [
	    {"id": "fd40b017-bf97-461c-8d30-d4e922b28edd",
	     "zone_id": "a3365b47-ee93-43ad-9a60-2b2ca96b1898",
	     "project_id": "16ade46c85a1435bb86d9138d37da57e",
	     "target_project_id": "232e37df46af42089710e2ae39111c2f",
	     "created_at": "2022-11-30T22:20:27.000000", "updated_at": null}
	  ],
	  "links": {"self": "%[1]s/zones/z-1/shares", "next": "%[1]s/zones/z-1/shares?marker=fd40b017-bf97-461c-8d30-d4e922b28edd"}
	}`
	const second = `{
	  "shared_zones": [
	    {"id": "s-2", "zone_id": "a3365b47-ee93-43ad-9a60-2b2ca96b1898",
	     "project_id": "16ade46c85a1435bb86d9138d37da57e", "target_project_id": "p-other",
	     "created_at": null, "updated_at": null}
	  ],
	  "links": {"self": "x"}
	}`
	var base string
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/zones/z-1/shares", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("marker") == "" {
			_, _ = fmt.Fprintf(w, first, base)
			return
		}
		_, _ = w.Write([]byte(second))
	})
	base = client.Endpoint[:len(client.Endpoint)-1]

	shares, err := listZoneShares(client, "z-1")
	require.NoError(t, err)
	require.Len(t, shares, 2, "the share on the second page must be read too")

	assert.Equal(t, "fd40b017-bf97-461c-8d30-d4e922b28edd", shares[0].ID)
	assert.Equal(t, "232e37df46af42089710e2ae39111c2f", shares[0].TargetProjectID,
		"the target is the project the zone is shared with, not the owner in project_id")
	assert.Equal(t, time.Date(2022, 11, 30, 22, 20, 27, 0, time.UTC), shares[0].CreatedAt)

	assert.Equal(t, "p-other", shares[1].TargetProjectID)
	assert.Nil(t, timePtr(shares[1].CreatedAt), "an absent creation time is null, not year 1")
}

func TestListZoneSharesEmpty(t *testing.T) {
	// Synthetic: a zone that is not shared.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"shared_zones": [], "links": {"self": "x"}}`))
	})

	shares, err := listZoneShares(client, "z-1")
	require.NoError(t, err)
	assert.Empty(t, shares)
}

func TestListZoneSharesErrors(t *testing.T) {
	// Synthetic: no cloud was read. 404 and 405 stand for a Designate without
	// shared zones and read as no shares. A refusal or a failure is an error,
	// so that it does not read as "not shared".
	tests := []struct {
		status int
		empty  bool
		kind   llx.ErrorKind
	}{
		{http.StatusNotFound, true, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusMethodNotAllowed, true, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusForbidden, false, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusUnauthorized, false, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusInternalServerError, false, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			})

			shares, err := listZoneShares(client, "z-1")
			if tt.empty {
				require.NoError(t, err)
				assert.Empty(t, shares)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
		})
	}
}

func TestSharedZonesUnsupportedTransport(t *testing.T) {
	// Synthetic: an error that is no HTTP answer must not read as a Designate
	// without shared zones.
	assert.False(t, sharedZonesUnsupported(errors.New("connection reset: 404")))
}

func TestZoneSharedByID(t *testing.T) {
	// Synthetic: no cloud was read. Three zones of one list answer: one shared,
	// one not, and one without the attribute, as a Designate before 2023.1
	// lists all of its zones.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/zones", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"zones": [
			{"id": "z-shared", "name": "a.example.com.", "shared": true},
			{"id": "z-own", "name": "b.example.com.", "shared": false},
			{"id": "z-old", "name": "c.example.com."}
		], "links": {"self": "x"}}`))
	})
	pages, err := zones.List(client, zones.ListOpts{}).AllPages(ctx())
	require.NoError(t, err)
	page, ok := pages.(zones.ZonePage)
	require.True(t, ok, "the zone list must come back as the page type dnsZones reads the attribute from")

	shared, err := zoneSharedByID(page)
	require.NoError(t, err)
	require.NotNil(t, shared["z-shared"])
	assert.True(t, *shared["z-shared"])
	require.NotNil(t, shared["z-own"])
	assert.False(t, *shared["z-own"])
	assert.Nil(t, shared["z-old"], "an absent attribute is unknown, not false")
}

func TestListedProject(t *testing.T) {
	// Synthetic: a project list as an admin token reads it.
	project := func(id string) *mqlOpenstackProject {
		return &mqlOpenstackProject{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	}
	wanted := project("p-2")
	list := []any{project("p-1"), wanted, project("p-22")}

	assert.Same(t, wanted, listedProject(list, "p-2"))
	assert.Nil(t, listedProject(list, "p-3"), "a project the token cannot see is not resolved")
	assert.Nil(t, listedProject(nil, "p-2"), "a token that may not list projects resolves none")
}
