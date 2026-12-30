// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/flavorprofiles"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/flavors"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// ---- openstack.octavia.flavor ----

type mqlOpenstackOctaviaFlavorInternal struct {
	cacheFlavorProfileID string
}

func (r *mqlOpenstackOctaviaFlavor) id() (string, error) {
	return "openstack.octavia.flavor/" + r.Id.Data, nil
}

// listOctaviaFlavors reads the flavors of the load-balancing service. A
// refusal is an error, so that it does not read as "no flavors".
func listOctaviaFlavors(client *gophercloud.ServiceClient) ([]flavors.Flavor, error) {
	pages, err := flavors.List(client, flavors.ListOpts{}).AllPages(ctx())
	if err != nil {
		return nil, classifyResponseError(err)
	}
	return flavors.ExtractFlavors(pages)
}

// octaviaFlavorArgs maps a flavor onto the fields of openstack.octavia.flavor.
func octaviaFlavorArgs(f flavors.Flavor) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("openstack.octavia.flavor/" + f.ID),
		"id":          llx.StringData(f.ID),
		"name":        llx.StringData(f.Name),
		"description": llx.StringData(f.Description),
		"enabled":     llx.BoolData(f.Enabled),
	}
}

func (o *mqlOpenstack) loadBalancerFlavors() ([]any, error) {
	client, err := conn(o.MqlRuntime).LoadBalancerClient()
	if err != nil {
		if serviceMissing(err) {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := listOctaviaFlavors(client)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, f := range items {
		res, err := CreateResource(o.MqlRuntime, "openstack.octavia.flavor", octaviaFlavorArgs(f))
		if err != nil {
			return nil, err
		}
		mqlFlavor := res.(*mqlOpenstackOctaviaFlavor)
		mqlFlavor.cacheFlavorProfileID = f.FlavorProfileId
		out = append(out, mqlFlavor)
	}
	return out, nil
}

// listedOctaviaFlavor returns the flavor with the given id from a flavor list,
// or nil when the list has none. An empty id matches nothing.
func listedOctaviaFlavor(list []any, id string) *mqlOpenstackOctaviaFlavor {
	if id == "" {
		return nil
	}
	for _, raw := range list {
		if f, ok := raw.(*mqlOpenstackOctaviaFlavor); ok && f.Id.Data == id {
			return f
		}
	}
	return nil
}

// flavor resolves the flavor of a load balancer through the flavor list the
// connection already holds. A refused flavor list is an error, and so is a
// flavor the list does not have: the field is null only when the load balancer
// names no flavor.
func (r *mqlOpenstackOctaviaLoadBalancer) flavor() (*mqlOpenstackOctaviaFlavor, error) {
	if r.cacheFlavorID == "" {
		r.Flavor.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetLoadBalancerFlavors()
	if list.Error != nil {
		return nil, list.Error
	}
	f := listedOctaviaFlavor(list.Data, r.cacheFlavorID)
	if f == nil {
		return nil, llx.NotFound(fmt.Errorf("openstack> the flavor list has no flavor %q", r.cacheFlavorID))
	}
	return f, nil
}

// profile resolves the flavor profile of a flavor through the flavor profile
// list the connection already holds. A refused flavor profile list is an
// error, not a null.
func (r *mqlOpenstackOctaviaFlavor) profile() (*mqlOpenstackOctaviaFlavorProfile, error) {
	if r.cacheFlavorProfileID == "" {
		r.Profile.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetLoadBalancerFlavorProfiles()
	if list.Error != nil {
		return nil, list.Error
	}
	p := listedOctaviaFlavorProfile(list.Data, r.cacheFlavorProfileID)
	if p == nil {
		return nil, llx.NotFound(fmt.Errorf("openstack> the flavor profile list has no flavor profile %q", r.cacheFlavorProfileID))
	}
	return p, nil
}

// ---- openstack.octavia.flavorProfile ----

type mqlOpenstackOctaviaFlavorProfileInternal struct {
	cacheFlavorData string
}

func (r *mqlOpenstackOctaviaFlavorProfile) id() (string, error) {
	return "openstack.octavia.flavorProfile/" + r.Id.Data, nil
}

// listOctaviaFlavorProfiles reads the flavor profiles of the load-balancing
// service. A refusal is an error, so that it does not read as "no flavor
// profiles".
func listOctaviaFlavorProfiles(client *gophercloud.ServiceClient) ([]flavorprofiles.FlavorProfile, error) {
	pages, err := flavorprofiles.List(client, flavorprofiles.ListOpts{}).AllPages(ctx())
	if err != nil {
		return nil, classifyResponseError(err)
	}
	return flavorprofiles.ExtractFlavorProfiles(pages)
}

// octaviaFlavorProfileArgs maps a flavor profile onto the fields of
// openstack.octavia.flavorProfile.
func octaviaFlavorProfileArgs(p flavorprofiles.FlavorProfile) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData("openstack.octavia.flavorProfile/" + p.ID),
		"id":           llx.StringData(p.ID),
		"name":         llx.StringData(p.Name),
		"providerName": llx.StringData(p.ProviderName),
	}
}

func (o *mqlOpenstack) loadBalancerFlavorProfiles() ([]any, error) {
	client, err := conn(o.MqlRuntime).LoadBalancerClient()
	if err != nil {
		if serviceMissing(err) {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := listOctaviaFlavorProfiles(client)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, p := range items {
		res, err := CreateResource(o.MqlRuntime, "openstack.octavia.flavorProfile", octaviaFlavorProfileArgs(p))
		if err != nil {
			return nil, err
		}
		mqlProfile := res.(*mqlOpenstackOctaviaFlavorProfile)
		mqlProfile.cacheFlavorData = p.FlavorData
		out = append(out, mqlProfile)
	}
	return out, nil
}

// listedOctaviaFlavorProfile returns the flavor profile with the given id from
// a flavor profile list, or nil when the list has none. An empty id matches
// nothing.
func listedOctaviaFlavorProfile(list []any, id string) *mqlOpenstackOctaviaFlavorProfile {
	if id == "" {
		return nil
	}
	for _, raw := range list {
		if p, ok := raw.(*mqlOpenstackOctaviaFlavorProfile); ok && p.Id.Data == id {
			return p
		}
	}
	return nil
}

// parseFlavorData decodes the flavor data of a flavor profile, which the API
// returns as JSON text. Empty text is nil. Anything other than one JSON object
// is an error instead of an empty object, so that settings this code cannot
// read do not look like a profile without settings.
func parseFlavorData(raw string) (map[string]any, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("openstack> cannot parse the flavor data of a flavor profile: %w", err))
	}
	if data == nil {
		return nil, llx.MalformedData(fmt.Errorf("openstack> the flavor data of a flavor profile is not a JSON object"))
	}
	return data, nil
}

func (r *mqlOpenstackOctaviaFlavorProfile) flavorData() (any, error) {
	data, err := parseFlavorData(r.cacheFlavorData)
	if err != nil {
		return nil, err
	}
	if data == nil {
		r.FlavorData.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return data, nil
}
