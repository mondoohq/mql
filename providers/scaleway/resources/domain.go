// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"

	domain "github.com/scaleway/scaleway-sdk-go/api/domain/v2beta1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// Domains are read from the registrar's list only: GetDomain would add the
// owner, technical and administrative contacts, which are personal data.
// GetDNSZoneTsigKey, which returns a secret, is never called.

type mqlScalewayDomainInternal struct {
	cacheProjectID string
}

func (r *mqlScaleway) domains() ([]any, error) {
	c := conn(r.MqlRuntime)
	orgID := c.OrganizationID()
	resp, err := domain.NewRegistrarAPI(c.Client()).ListDomains(&domain.RegistrarAPIListDomainsRequest{
		OrganizationID: &orgID,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permDomainsDNSReadOnly)
	}
	out := make([]any, 0, len(resp.Domains))
	for _, d := range resp.Domains {
		if d == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.domain", domainArgs(d))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayDomain).cacheProjectID = d.ProjectID
		out = append(out, res)
	}
	return out, nil
}

func domainArgs(d *domain.DomainSummary) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":             llx.StringData("scaleway.domain/" + d.Domain),
		"name":             llx.StringData(d.Domain),
		"status":           llx.StringData(enumString(d.Status)),
		"registrar":        llx.StringData(d.Registrar),
		"external":         llx.BoolData(d.IsExternal),
		"dnssecStatus":     llx.StringData(enumString(d.DnssecStatus)),
		"dnssecEnabled":    llx.BoolData(d.DnssecStatus == domain.DomainFeatureStatusEnabled),
		"autoRenewStatus":  llx.StringData(enumString(d.AutoRenewStatus)),
		"autoRenewEnabled": llx.BoolData(d.AutoRenewStatus == domain.DomainFeatureStatusEnabled),
		"eppCodes":         llx.ArrayData(strsToAny(d.EppCode), types.String),
		"transferLocked":   llx.BoolData(slices.Contains(d.EppCode, "clientTransferProhibited")),
		"pendingTrade":     llx.BoolData(d.PendingTrade),
		"createdAt":        llx.TimeDataPtr(d.CreatedAt),
		"updatedAt":        llx.TimeDataPtr(d.UpdatedAt),
		"expiresAt":        llx.TimeDataPtr(d.ExpiredAt),
	}
}

func (r *mqlScalewayDomain) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayDomain) dnsZones() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	zones := rt.GetDnsZones()
	if zones.Error != nil {
		return nil, zones.Error
	}
	return filterList(zones.Data, func(z *mqlScalewayDnsZone) bool { return z.DomainName.Data == r.Name.Data }), nil
}

type mqlScalewayDnsZoneInternal struct {
	cacheProjectID string
}

func (r *mqlScaleway) dnsZones() ([]any, error) {
	c := conn(r.MqlRuntime)
	orgID := c.OrganizationID()
	resp, err := domain.NewAPI(c.Client()).ListDNSZones(&domain.ListDNSZonesRequest{
		OrganizationID: &orgID,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permDomainsDNSReadOnly)
	}
	out := make([]any, 0, len(resp.DNSZones))
	for _, z := range resp.DNSZones {
		if z == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.dnsZone", dnsZoneArgs(z))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayDnsZone).cacheProjectID = z.ProjectID
		out = append(out, res)
	}
	return out, nil
}

// zoneName is the zone's fully qualified name: the subdomain, if any, in
// front of the domain.
func zoneName(z *domain.DNSZone) string {
	if z.Subdomain == "" {
		return z.Domain
	}
	return z.Subdomain + "." + z.Domain
}

func dnsZoneArgs(z *domain.DNSZone) map[string]*llx.RawData {
	linked := make([]any, 0, len(z.LinkedProducts))
	for _, p := range z.LinkedProducts {
		linked = append(linked, enumString(p))
	}
	name := zoneName(z)
	return map[string]*llx.RawData{
		"__id":               llx.StringData("scaleway.dnsZone/" + name),
		"name":               llx.StringData(name),
		"domainName":         llx.StringData(z.Domain),
		"subdomain":          llx.StringData(z.Subdomain),
		"status":             llx.StringData(enumString(z.Status)),
		"message":            llx.StringData(strPtr(z.Message)),
		"nameservers":        llx.ArrayData(strsToAny(z.Ns), types.String),
		"defaultNameservers": llx.ArrayData(strsToAny(z.NsDefault), types.String),
		"primaryNameservers": llx.ArrayData(strsToAny(z.NsMaster), types.String),
		"linkedProducts":     llx.ArrayData(linked, types.String),
		"updatedAt":          llx.TimeDataPtr(z.UpdatedAt),
	}
}

func (r *mqlScalewayDnsZone) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayDnsZone) domain() (*mqlScalewayDomain, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	domains := rt.GetDomains()
	if domains.Error != nil {
		return nil, domains.Error
	}
	d, ok, err := lookupByID(r.MqlRuntime, domains.Data, r.DomainName.Data, func(d *mqlScalewayDomain) string { return d.Name.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Domain.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return d, nil
}
