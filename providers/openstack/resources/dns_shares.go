// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/dns/v2/zones"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// zoneShared is the part of a Designate zone that gophercloud's Zone does not
// decode.
type zoneShared struct {
	ID     string `json:"id"`
	Shared *bool  `json:"shared"`
}

// zoneSharedByID reads the `shared` attribute of every zone in a list
// response. A zone the cloud reports no attribute for maps to nil, which is
// what a Designate before 2023.1 does for all of them.
func zoneSharedByID(page zones.ZonePage) (map[string]*bool, error) {
	var body struct {
		Zones []zoneShared `json:"zones"`
	}
	if err := page.ExtractInto(&body); err != nil {
		return nil, err
	}
	out := make(map[string]*bool, len(body.Zones))
	for _, z := range body.Zones {
		out[z.ID] = z.Shared
	}
	return out, nil
}

// sharedZonesUnsupported reports whether err is the answer of a Designate
// that has no shared zones (before 2023.1): it does not route the shares
// path, which it answers with 404, or with 405 where the path falls to
// another handler. A zone that comes from the zone list exists, so a 404 on
// its shares is not a missing zone.
func sharedZonesUnsupported(err error) bool {
	resp, ok := errors.AsType[gophercloud.ErrUnexpectedResponseCode](err)
	return ok && (resp.Actual == http.StatusNotFound || resp.Actual == http.StatusMethodNotAllowed)
}

// listZoneShares reads the shares of one zone, following Designate's page
// links. A Designate without shared zones has none; a refused call is an
// error.
func listZoneShares(client *gophercloud.ServiceClient, zoneID string) ([]zones.ZoneShare, error) {
	pages, err := zones.ListShares(client, zoneID, nil).AllPages(ctx())
	if err != nil {
		if sharedZonesUnsupported(err) {
			return nil, nil
		}
		return nil, classifyResponseError(err)
	}
	return zones.ExtractZoneShares(pages)
}

func (r *mqlOpenstackDnsZone) shares() ([]any, error) {
	client, err := conn(r.MqlRuntime).DNSClient()
	if err != nil {
		if serviceMissing(err) {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := listZoneShares(client, r.Id.Data)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for _, s := range items {
		res, err := CreateResource(r.MqlRuntime, "openstack.dns.zone.share", map[string]*llx.RawData{
			"__id":            llx.StringData("openstack.dns.zone.share/" + s.ID),
			"id":              llx.StringData(s.ID),
			"targetProjectId": llx.StringData(s.TargetProjectID),
			"createdAt":       llx.TimeDataPtr(timePtr(s.CreatedAt)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// ---- openstack.dns.zone.share ----

func (r *mqlOpenstackDnsZoneShare) id() (string, error) {
	return "openstack.dns.zone.share/" + r.Id.Data, nil
}

// listedProject returns the project with the given id from a project list, or
// nil when the list does not hold it.
func listedProject(list []any, id string) *mqlOpenstackProject {
	for _, raw := range list {
		if p, ok := raw.(*mqlOpenstackProject); ok && p.Id.Data == id {
			return p
		}
	}
	return nil
}

// targetProject resolves the project through the project list the connection
// already holds. A project the credentials cannot read is null, not a project
// with nothing but an id. The scoped project is the one exception a token
// that may not list projects can still read, so it goes through the project
// lookup.
func (r *mqlOpenstackDnsZoneShare) targetProject() (*mqlOpenstackProject, error) {
	id := r.TargetProjectId.Data
	null := func() (*mqlOpenstackProject, error) {
		r.TargetProject.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if id == "" {
		return null()
	}
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	scoped := id == conn(r.MqlRuntime).ProjectID()
	list := root.(*mqlOpenstack).GetProjects()
	if list.Error != nil && !scoped {
		// A list that could not be read says nothing about another project,
		// so the refusal is returned, not a null.
		return nil, list.Error
	}
	if list.Error == nil {
		if p := listedProject(list.Data, id); p != nil {
			return p, nil
		}
		if !scoped {
			return null()
		}
	}
	res, err := NewResource(r.MqlRuntime, "openstack.project", map[string]*llx.RawData{
		"id": llx.StringData(id),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackProject), nil
}
