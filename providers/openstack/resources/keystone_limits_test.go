// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/limits"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/registeredlimits"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestListRegisteredLimits(t *testing.T) {
	// Synthetic: no cloud was read. The keys are the ones gophercloud's
	// registeredlimits.RegisteredLimit reads; the second entry names no region
	// and has no description, which Keystone sends as JSON null.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/registered_limits", r.URL.Path)
		writeJSON(w, `{"registered_limits": [
			{"id": "reglimit-volumes", "service_id": "service-volume", "region_id": "region-one",
			 "resource_name": "volume", "default_limit": 11, "description": "volumes per project"},
			{"id": "reglimit-servers", "service_id": "service-compute", "region_id": null,
			 "resource_name": "servers", "default_limit": 0, "description": null}
		], "links": {"next": null}}`)
	})

	items, err := listRegisteredLimits(client)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "service-volume", items[0].ServiceID)
	assert.Equal(t, "region-one", items[0].RegionID)
	assert.Equal(t, "service-compute", items[1].ServiceID)
	assert.Equal(t, "", items[1].RegionID, "a registered limit without a region has no region id to resolve")

	args := registeredLimitArgs(items[0])
	assert.Equal(t, "openstack.identity.registeredLimit/reglimit-volumes", args["__id"].Value)
	assert.Equal(t, "reglimit-volumes", args["id"].Value)
	assert.Equal(t, "volume", args["resourceName"].Value)
	assert.Equal(t, int64(11), args["defaultLimit"].Value)
	assert.Equal(t, "volumes per project", args["description"].Value)

	args = registeredLimitArgs(items[1])
	assert.Equal(t, "servers", args["resourceName"].Value)
	assert.Equal(t, int64(0), args["defaultLimit"].Value)
	assert.Equal(t, "", args["description"].Value)
}

func TestListLimits(t *testing.T) {
	// Synthetic: no cloud was read. The keys are the ones gophercloud's
	// limits.Limit reads; the first entry is set for a project and the second
	// for a domain.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/limits", r.URL.Path)
		writeJSON(w, `{"limits": [
			{"id": "limit-web-volumes", "service_id": "service-volume", "region_id": "region-one",
			 "project_id": "project-web", "domain_id": null,
			 "resource_name": "volume", "resource_limit": 25, "description": "web team"},
			{"id": "limit-domain-servers", "service_id": "service-compute", "region_id": null,
			 "project_id": null, "domain_id": "domain-retail",
			 "resource_name": "servers", "resource_limit": 40, "description": null}
		], "links": {"next": null}}`)
	})

	items, err := listLimits(client)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "service-volume", items[0].ServiceID)
	assert.Equal(t, "region-one", items[0].RegionID)
	assert.Equal(t, "project-web", items[0].ProjectID)
	assert.Equal(t, "", items[0].DomainID)
	assert.Equal(t, "service-compute", items[1].ServiceID)
	assert.Equal(t, "", items[1].RegionID)
	assert.Equal(t, "", items[1].ProjectID)
	assert.Equal(t, "domain-retail", items[1].DomainID)

	args := limitArgs(items[0])
	assert.Equal(t, "openstack.identity.limit/limit-web-volumes", args["__id"].Value)
	assert.Equal(t, "limit-web-volumes", args["id"].Value)
	assert.Equal(t, "volume", args["resourceName"].Value)
	assert.Equal(t, int64(25), args["resourceLimit"].Value)
	assert.Equal(t, "web team", args["description"].Value)

	args = limitArgs(items[1])
	assert.Equal(t, "servers", args["resourceName"].Value)
	assert.Equal(t, int64(40), args["resourceLimit"].Value)
}

func TestLimitIDsDoNotCollide(t *testing.T) {
	// Synthetic: a registered limit and a limit that carry the same id. The two
	// are different resources and must not share a cache key.
	registered := registeredLimitArgs(registeredlimits.RegisteredLimit{ID: "same-id"})
	limit := limitArgs(limits.Limit{ID: "same-id"})
	assert.NotEqual(t, registered["__id"].Value, limit["__id"].Value)
}

func TestListLimitsPages(t *testing.T) {
	// Synthetic: two pages joined by the links.next key that gophercloud's
	// LimitPage and RegisteredLimitPage follow.
	var calls atomic.Int32
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		key := r.URL.Path[1:]
		if r.URL.Query().Get("page") == "2" {
			writeJSON(w, `{"`+key+`": [{"id": "second"}], "links": {"next": null}}`)
			return
		}
		next := "http://" + r.Host + r.URL.Path + "?page=2"
		writeJSON(w, `{"`+key+`": [{"id": "first"}], "links": {"next": "`+next+`"}}`)
	})

	registered, err := listRegisteredLimits(client)
	require.NoError(t, err)
	require.Len(t, registered, 2)
	assert.Equal(t, "first", registered[0].ID)
	assert.Equal(t, "second", registered[1].ID)
	assert.Equal(t, int32(2), calls.Load())

	items, err := listLimits(client)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "first", items[0].ID)
	assert.Equal(t, "second", items[1].ID)
	assert.Equal(t, int32(4), calls.Load())
}

func TestLimitReadErrors(t *testing.T) {
	// Synthetic: no cloud was read. A refusal or a failure is an error, so
	// that it does not read as an empty list or as a missing model.
	tests := []struct {
		status int
		kind   llx.ErrorKind
	}{
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusInternalServerError, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			})

			registered, err := listRegisteredLimits(client)
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Nil(t, registered)

			items, err := listLimits(client)
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Nil(t, items)

			model, err := getLimitEnforcementModel(client)
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Nil(t, model)
		})
	}
}

func TestListedLimits(t *testing.T) {
	// Synthetic: a limit list of four, as identityLimits builds it: two limits
	// of one project, one of another project and one of a domain.
	limit := func(projectID, domainID string) *mqlOpenstackIdentityLimit {
		l := &mqlOpenstackIdentityLimit{}
		l.cacheProjectID = projectID
		l.cacheDomainID = domainID
		return l
	}
	webVolumes := limit("project-web", "")
	dbVolumes := limit("project-db", "")
	webServers := limit("project-web", "")
	retailServers := limit("", "domain-retail")
	list := []any{webVolumes, dbVolumes, "not a limit", webServers, retailServers}

	got := listedLimits(list, limitOwnerProject, "project-web")
	require.Len(t, got, 2)
	assert.Same(t, webVolumes, got[0])
	assert.Same(t, webServers, got[1])

	got = listedLimits(list, limitOwnerDomain, "domain-retail")
	require.Len(t, got, 1)
	assert.Same(t, retailServers, got[0])

	assert.Empty(t, listedLimits(list, limitOwnerProject, "domain-retail"), "a domain id does not select the limits of a project")
	assert.Empty(t, listedLimits(list, limitOwnerDomain, "project-web"), "a project id does not select the limits of a domain")
	assert.Empty(t, listedLimits(list, limitOwnerProject, "project-gone"))

	// Synthetic: a project or domain without an id. The limit of a domain has
	// an empty project id, and must not be handed to such a project.
	assert.Empty(t, listedLimits(list, limitOwnerProject, ""))
	assert.Empty(t, listedLimits(list, limitOwnerDomain, ""))
	assert.NotNil(t, listedLimits(nil, limitOwnerProject, "project-web"), "no limits is an empty list, not null")
}

func TestGetLimitEnforcementModel(t *testing.T) {
	name := func(m *limits.EnforcementModel) string { return m.Name }
	description := func(m *limits.EnforcementModel) string { return m.Description }

	t.Run("model", func(t *testing.T) {
		// Synthetic: no cloud was read. The keys are the ones gophercloud's
		// limits.EnforcementModel reads, and "flat" is the name its own test
		// fixture carries.
		client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/limits/model", r.URL.Path)
			writeJSON(w, `{"model": {"name": "flat", "description": "limits are not nested"}}`)
		})

		model, err := getLimitEnforcementModel(client)
		require.NoError(t, err)
		require.NotNil(t, model)

		v, ok := modelValue(model, name)
		assert.True(t, ok)
		assert.Equal(t, "flat", v)
		v, ok = modelValue(model, description)
		assert.True(t, ok)
		assert.Equal(t, "limits are not nested", v)
	})

	t.Run("no model", func(t *testing.T) {
		// Synthetic: an answer without a model, which no cloud showed. The
		// fields read as unreported instead of as an empty name.
		client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, `{"model": null}`)
		})

		model, err := getLimitEnforcementModel(client)
		require.NoError(t, err)
		assert.Nil(t, model)

		v, ok := modelValue(model, name)
		assert.False(t, ok)
		assert.Equal(t, "", v)
	})

	t.Run("model without a description", func(t *testing.T) {
		// Synthetic: a model that carries a name and a null description.
		v, ok := modelValue(&limits.EnforcementModel{Name: "flat"}, description)
		assert.False(t, ok, "an empty description is unreported, not an empty string")
		assert.Equal(t, "", v)
		_, ok = modelValue(&limits.EnforcementModel{Name: "flat"}, name)
		assert.True(t, ok)
	})
}
