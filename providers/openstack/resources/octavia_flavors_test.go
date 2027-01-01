// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/flavorprofiles"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/flavors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestListOctaviaFlavors(t *testing.T) {
	// Synthetic: no cloud was read. The keys are the ones gophercloud's
	// flavors.Flavor reads; the second entry is a disabled flavor without a
	// description, which arrives as JSON null.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/lbaas/flavors", r.URL.Path)
		writeJSON(w, `{"flavors": [
			{"id": "flavor-ha", "name": "high-availability", "description": "two amphorae",
			 "enabled": true, "flavor_profile_id": "profile-standby"},
			{"id": "flavor-basic", "name": "basic", "description": null,
			 "enabled": false, "flavor_profile_id": "profile-single"}
		]}`)
	})

	items, err := listOctaviaFlavors(client)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "profile-standby", items[0].FlavorProfileId)
	assert.Equal(t, "profile-single", items[1].FlavorProfileId)

	args := octaviaFlavorArgs(items[0])
	assert.Equal(t, "openstack.octavia.flavor/flavor-ha", args["__id"].Value)
	assert.Equal(t, "flavor-ha", args["id"].Value)
	assert.Equal(t, "high-availability", args["name"].Value)
	assert.Equal(t, "two amphorae", args["description"].Value)
	assert.Equal(t, true, args["enabled"].Value)

	args = octaviaFlavorArgs(items[1])
	assert.Equal(t, "basic", args["name"].Value)
	assert.Equal(t, "", args["description"].Value)
	assert.Equal(t, false, args["enabled"].Value)
}

func TestListOctaviaFlavorProfiles(t *testing.T) {
	// Synthetic: no cloud was read. The keys are the ones gophercloud's
	// flavorprofiles.FlavorProfile reads, and the flavor data is the JSON text
	// its own test fixture carries.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/lbaas/flavorprofiles", r.URL.Path)
		writeJSON(w, `{"flavorprofiles": [
			{"id": "profile-standby", "name": "amphora-act-stdby", "provider_name": "amphora",
			 "flavor_data": "{\"loadbalancer_topology\": \"ACTIVE_STANDBY\"}"},
			{"id": "profile-plain", "name": "plain", "provider_name": "ovn", "flavor_data": null}
		]}`)
	})

	items, err := listOctaviaFlavorProfiles(client)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, `{"loadbalancer_topology": "ACTIVE_STANDBY"}`, items[0].FlavorData)
	assert.Equal(t, "", items[1].FlavorData)

	args := octaviaFlavorProfileArgs(items[0])
	assert.Equal(t, "openstack.octavia.flavorProfile/profile-standby", args["__id"].Value)
	assert.Equal(t, "profile-standby", args["id"].Value)
	assert.Equal(t, "amphora-act-stdby", args["name"].Value)
	assert.Equal(t, "amphora", args["providerName"].Value)

	args = octaviaFlavorProfileArgs(items[1])
	assert.Equal(t, "plain", args["name"].Value)
	assert.Equal(t, "ovn", args["providerName"].Value)
}

func TestOctaviaFlavorIDsDoNotCollide(t *testing.T) {
	// Synthetic: a flavor and a flavor profile that carry the same id. The two
	// are different resources and must not share a cache key.
	flavor := octaviaFlavorArgs(flavors.Flavor{ID: "same-id"})
	profile := octaviaFlavorProfileArgs(flavorprofiles.FlavorProfile{ID: "same-id"})
	assert.NotEqual(t, flavor["__id"].Value, profile["__id"].Value)
}

func TestListOctaviaFlavorsPages(t *testing.T) {
	// Synthetic: two pages joined by the flavors_links and flavorprofiles_links
	// keys that gophercloud's FlavorPage and FlavorProfilePage follow.
	var calls atomic.Int32
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		key := r.URL.Path[len("/lbaas/"):]
		if r.URL.Query().Get("marker") == "first" {
			writeJSON(w, `{"`+key+`": [{"id": "second"}], "`+key+`_links": []}`)
			return
		}
		next := "http://" + r.Host + r.URL.Path + "?marker=first"
		writeJSON(w, `{"`+key+`": [{"id": "first"}], "`+key+`_links": [{"rel": "next", "href": "`+next+`"}]}`)
	})

	items, err := listOctaviaFlavors(client)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "first", items[0].ID)
	assert.Equal(t, "second", items[1].ID)
	assert.Equal(t, int32(2), calls.Load())

	profiles, err := listOctaviaFlavorProfiles(client)
	require.NoError(t, err)
	require.Len(t, profiles, 2)
	assert.Equal(t, "first", profiles[0].ID)
	assert.Equal(t, "second", profiles[1].ID)
	assert.Equal(t, int32(4), calls.Load())
}

func TestOctaviaFlavorReadErrors(t *testing.T) {
	// Synthetic: no cloud was read. A refusal or a failure is an error, so
	// that it does not read as an empty list.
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

			items, err := listOctaviaFlavors(client)
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Nil(t, items)

			profiles, err := listOctaviaFlavorProfiles(client)
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Nil(t, profiles)
		})
	}
}

func TestListedOctaviaFlavor(t *testing.T) {
	// Synthetic: a flavor list of two, as loadBalancerFlavors builds it, with
	// an entry of another kind in between.
	flavor := func(id string) *mqlOpenstackOctaviaFlavor {
		return &mqlOpenstackOctaviaFlavor{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	}
	ha := flavor("flavor-ha")
	basic := flavor("flavor-basic")
	list := []any{ha, "not a flavor", basic}

	assert.Same(t, ha, listedOctaviaFlavor(list, "flavor-ha"))
	assert.Same(t, basic, listedOctaviaFlavor(list, "flavor-basic"))
	assert.Nil(t, listedOctaviaFlavor(list, "flavor-gone"))
	assert.Nil(t, listedOctaviaFlavor(nil, "flavor-ha"))

	// Synthetic: a flavor without an id in the list. A load balancer that
	// names no flavor must not be handed it.
	assert.Nil(t, listedOctaviaFlavor([]any{flavor("")}, ""))
}

func TestListedOctaviaFlavorProfile(t *testing.T) {
	// Synthetic: a flavor profile list of two, as loadBalancerFlavorProfiles
	// builds it, with a flavor that carries the id of a profile in between.
	profile := func(id string) *mqlOpenstackOctaviaFlavorProfile {
		return &mqlOpenstackOctaviaFlavorProfile{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	}
	standby := profile("profile-standby")
	single := profile("profile-single")
	flavor := &mqlOpenstackOctaviaFlavor{Id: plugin.TValue[string]{Data: "profile-single", State: plugin.StateIsSet}}
	list := []any{standby, flavor, single}

	assert.Same(t, standby, listedOctaviaFlavorProfile(list, "profile-standby"))
	assert.Same(t, single, listedOctaviaFlavorProfile(list, "profile-single"))
	assert.Nil(t, listedOctaviaFlavorProfile(list, "profile-gone"))

	// Synthetic: a profile without an id in the list. A flavor that names no
	// profile must not be handed it.
	assert.Nil(t, listedOctaviaFlavorProfile([]any{profile("")}, ""))
}

func TestParseFlavorData(t *testing.T) {
	t.Run("object", func(t *testing.T) {
		// Synthetic: the flavor data of gophercloud's own test fixture, with a
		// second key of another type added.
		got, err := parseFlavorData(`{"loadbalancer_topology": "ACTIVE_STANDBY", "example_count": 2}`)
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"loadbalancer_topology": "ACTIVE_STANDBY", "example_count": float64(2)}, got)
	})

	t.Run("empty object", func(t *testing.T) {
		// Synthetic: a profile whose flavor data sets nothing. It is an empty
		// object, not null.
		got, err := parseFlavorData(`{}`)
		require.NoError(t, err)
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})

	// Synthetic: a profile without flavor data; no target showed this.
	for _, raw := range []string{"", "  \n"} {
		t.Run("absent", func(t *testing.T) {
			got, err := parseFlavorData(raw)
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}

	// Synthetic: text that is not one JSON object; no target showed this. It is
	// an error, so that it does not read as a profile without settings.
	for _, raw := range []string{`{"loadbalancer_topology": `, `["SINGLE"]`, `"SINGLE"`, `null`, `{} {}`} {
		t.Run("malformed "+raw, func(t *testing.T) {
			got, err := parseFlavorData(raw)
			require.Error(t, err)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
			assert.Nil(t, got)
		})
	}
}

func TestOctaviaFlavorProfileFlavorData(t *testing.T) {
	// Synthetic: a profile without flavor data reads as null, and one with
	// flavor data does not.
	absent := &mqlOpenstackOctaviaFlavorProfile{}
	got, err := absent.flavorData()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, absent.FlavorData.State)

	present := &mqlOpenstackOctaviaFlavorProfile{}
	present.cacheFlavorData = `{"loadbalancer_topology": "SINGLE"}`
	got, err = present.flavorData()
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"loadbalancer_topology": "SINGLE"}, got)
	assert.NotEqual(t, plugin.StateIsSet|plugin.StateIsNull, present.FlavorData.State)
}

func TestOctaviaFlavorReferencesWithoutID(t *testing.T) {
	// Synthetic: a load balancer that names no flavor and a flavor that names
	// no profile. Both fields are null and neither asks the runtime for a list
	// (the runtime is nil here, so a lookup would panic).
	lb := &mqlOpenstackOctaviaLoadBalancer{}
	flavor, err := lb.flavor()
	require.NoError(t, err)
	assert.Nil(t, flavor)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, lb.Flavor.State)

	f := &mqlOpenstackOctaviaFlavor{}
	profile, err := f.profile()
	require.NoError(t, err)
	assert.Nil(t, profile)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, f.Profile.State)
}
