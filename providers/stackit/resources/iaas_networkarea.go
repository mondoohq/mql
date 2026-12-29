// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"
	"sync/atomic"

	iaas "github.com/stackitcloud/stackit-sdk-go/services/iaas/v2api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// mqlStackitNetworkAreaInternal holds what the area's regional and
// organization-scoped calls need beyond the area's own ID.
type mqlStackitNetworkAreaInternal struct {
	// UUID of the organization that owns the area. Every network area
	// endpoint is keyed by it.
	cacheOrganizationID string

	// The area's configuration in the connection's region, read once through
	// GetNetworkAreaRegion and shared by the regional fields. regionErr holds
	// a refusal, which is kept so that the other regional fields do not repeat
	// a call that is refused again. Other failures are not kept.
	regionFetched atomic.Bool
	regionDetail  *iaas.RegionalArea
	regionErr     error
	regionLock    sync.Mutex
}

func (r *mqlStackitNetworkArea) id() (string, error) {
	return "stackit.networkArea/" + r.Id.Data, nil
}

// projectAreaID returns the UUID of the organization network area an IaaS
// project record names. It is empty when the project sits in one of the
// platform's static areas (PUBLIC, SCHWARZ), which are not areas of the
// organization and cannot be read through the network area endpoints.
func projectAreaID(p *iaas.Project) string {
	if p == nil || p.AreaId.String == nil {
		return ""
	}
	return *p.AreaId.String
}

// networkArea resolves the network area the project is attached to. The
// project's own IaaS record names the area, so no walk over the
// organization's areas is needed; the organization UUID the area endpoints
// are keyed by comes from the ancestry chain on the project response.
func (r *mqlStackitProject) networkArea() (*mqlStackitNetworkArea, error) {
	d, err := r.fetchIaasDetail()
	if err != nil {
		return nil, err
	}
	areaID := projectAreaID(d)
	org := projectOrganization(r.cacheParents)
	if areaID == "" || org == nil || org.GetId() == "" {
		return markNull[mqlStackitNetworkArea](&r.NetworkArea)
	}
	client, err := conn(r.MqlRuntime).IaaS()
	if err != nil {
		return nil, err
	}
	area, err := client.DefaultAPI.GetNetworkArea(bgctx(), org.GetId(), areaID).Execute()
	if err != nil {
		if isAccessDenied(err) {
			return nil, refusal(err)
		}
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "stackit.networkArea", networkAreaArgs(areaID, area))
	if err != nil {
		return nil, err
	}
	out := res.(*mqlStackitNetworkArea)
	out.cacheOrganizationID = org.GetId()
	return out, nil
}

// networkAreaArgs maps an area record onto the resource. The ID comes from
// the caller because the record's own id is optional in the API model.
func networkAreaArgs(areaID string, area *iaas.NetworkArea) map[string]*llx.RawData {
	createdAt, okCreated := area.GetCreatedAtOk()
	updatedAt, okUpdated := area.GetUpdatedAtOk()
	count, _ := area.GetProjectCountOk()
	return map[string]*llx.RawData{
		"id":           llx.StringData(areaID),
		"name":         llx.StringData(area.GetName()),
		"projectCount": llx.IntDataPtr(count),
		"createdAt":    llx.TimeDataPtr(timeOrNil(createdAt, okCreated)),
		"updatedAt":    llx.TimeDataPtr(timeOrNil(updatedAt, okUpdated)),
		"labels":       labelData(area.GetLabels()),
	}
}

func (r *mqlStackitNetworkArea) projectIds() ([]any, error) {
	client, err := conn(r.MqlRuntime).IaaS()
	if err != nil {
		return nil, err
	}
	resp, err := client.DefaultAPI.ListNetworkAreaProjects(bgctx(), r.cacheOrganizationID, r.Id.Data).Execute()
	if err != nil {
		if isAccessDenied(err) {
			return nil, refusal(err)
		}
		return nil, err
	}
	return strSlice(resp.GetItems()), nil
}

// fetchRegion reads the area's configuration in the connection's region
// once. A nil result with a nil error means the area is not configured in
// that region, and the fields it feeds report null.
func (r *mqlStackitNetworkArea) fetchRegion() (*iaas.RegionalArea, error) {
	if r.regionFetched.Load() {
		return r.regionDetail, r.regionErr
	}
	r.regionLock.Lock()
	defer r.regionLock.Unlock()
	if r.regionFetched.Load() {
		return r.regionDetail, r.regionErr
	}
	c := conn(r.MqlRuntime)
	client, err := c.IaaS()
	if err != nil {
		return nil, err
	}
	resp, err := client.DefaultAPI.GetNetworkAreaRegion(bgctx(), r.cacheOrganizationID, r.Id.Data, c.Region()).Execute()
	if err != nil {
		if isNotFound(err) {
			r.regionFetched.Store(true)
			return nil, nil
		}
		if isAccessDenied(err) {
			r.regionErr = refusal(err)
			r.regionFetched.Store(true)
			return nil, r.regionErr
		}
		return nil, err
	}
	r.regionDetail = resp
	r.regionFetched.Store(true)
	return r.regionDetail, nil
}

// fetchRegionIPv4 returns the IPv4 block of the regional configuration, nil
// when the area is not configured in the region or the record carries none.
func (r *mqlStackitNetworkArea) fetchRegionIPv4() (*iaas.RegionalAreaIPv4, error) {
	d, err := r.fetchRegion()
	if err != nil || d == nil {
		return nil, err
	}
	v4, ok := d.GetIpv4Ok()
	if !ok {
		return nil, nil
	}
	return v4, nil
}

func (r *mqlStackitNetworkArea) state() (string, error) {
	d, err := r.fetchRegion()
	if err != nil {
		return "", err
	}
	if d == nil || d.Status == nil {
		r.State.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.Status, nil
}

// networkRangePrefixes returns the CIDR of every range, in API order.
func networkRangePrefixes(ranges []iaas.NetworkRange) []string {
	out := make([]string, 0, len(ranges))
	for i := range ranges {
		if p := ranges[i].GetPrefix(); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (r *mqlStackitNetworkArea) networkRanges() ([]any, error) {
	v4, err := r.fetchRegionIPv4()
	if err != nil {
		return nil, err
	}
	if v4 == nil {
		r.NetworkRanges.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return strSlice(networkRangePrefixes(v4.GetNetworkRanges())), nil
}

func (r *mqlStackitNetworkArea) transferNetwork() (string, error) {
	v4, err := r.fetchRegionIPv4()
	if err != nil {
		return "", err
	}
	if v4 == nil {
		r.TransferNetwork.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return v4.GetTransferNetwork(), nil
}

func (r *mqlStackitNetworkArea) defaultNameservers() ([]any, error) {
	v4, err := r.fetchRegionIPv4()
	if err != nil {
		return nil, err
	}
	if v4 == nil {
		r.DefaultNameservers.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return strSlice(v4.GetDefaultNameservers()), nil
}

func (r *mqlStackitNetworkArea) defaultPrefixLength() (int64, error) {
	v4, err := r.fetchRegionIPv4()
	if err != nil {
		return 0, err
	}
	if v4 == nil {
		r.DefaultPrefixLength.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return v4.GetDefaultPrefixLen(), nil
}

func (r *mqlStackitNetworkArea) minPrefixLength() (int64, error) {
	v4, err := r.fetchRegionIPv4()
	if err != nil {
		return 0, err
	}
	if v4 == nil {
		r.MinPrefixLength.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return v4.GetMinPrefixLen(), nil
}

func (r *mqlStackitNetworkArea) maxPrefixLength() (int64, error) {
	v4, err := r.fetchRegionIPv4()
	if err != nil {
		return 0, err
	}
	if v4 == nil {
		r.MaxPrefixLength.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return v4.GetMaxPrefixLen(), nil
}

// routes lists the area's static routes in the connection's region. An area
// that is not configured in the region has none, so the regional record is
// consulted first and the route list is not requested for it.
func (r *mqlStackitNetworkArea) routes() ([]any, error) {
	d, err := r.fetchRegion()
	if err != nil {
		return nil, err
	}
	if d == nil {
		return []any{}, nil
	}
	c := conn(r.MqlRuntime)
	client, err := c.IaaS()
	if err != nil {
		return nil, err
	}
	resp, err := client.DefaultAPI.ListNetworkAreaRoutes(bgctx(), r.cacheOrganizationID, r.Id.Data, c.Region()).Execute()
	if err != nil {
		if isAccessDenied(err) {
			return nil, refusal(err)
		}
		return nil, err
	}
	items := resp.GetItems()
	out := make([]any, 0, len(items))
	for i := range items {
		// The parent key carries the area, so an area route never shares a
		// cache entry with a route of one of the area's routing tables.
		res, err := CreateResource(r.MqlRuntime, "stackit.routingTable.route", routeArgs("networkArea/"+r.Id.Data, &items[i]))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
