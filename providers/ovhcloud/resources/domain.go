// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// domainRecord is GET /domain/{serviceName}.
type domainRecord struct {
	Domain             string          `json:"domain"`
	State              string          `json:"state"`
	SuspensionState    string          `json:"suspensionState"`
	TransferLockStatus string          `json:"transferLockStatus"`
	DnssecState        string          `json:"dnssecState"`
	DnssecSupported    bool            `json:"dnssecSupported"`
	NameServerType     string          `json:"nameServerType"`
	NameServers        []domainNSEntry `json:"nameServers"`
	RenewalState       string          `json:"renewalState"`
	OwoSupported       bool            `json:"owoSupported"`
	Offer              string          `json:"offer"`
	ExpirationDate     ovhTime         `json:"expirationDate"`
	RenewalDate        ovhTime         `json:"renewalDate"`
	LastUpdate         ovhTime         `json:"lastUpdate"`
	IAM                *iamMetadata    `json:"iam"`
}

type domainNSEntry struct {
	NameServer string `json:"nameServer"`
}

func newDomain(runtime *plugin.Runtime, name string) (plugin.Resource, error) {
	var rec domainRecord
	if err := apiGet(runtime, "/domain/"+esc(name), "domain:apiovh:get", &rec); err != nil {
		return nil, err
	}
	if rec.Domain == "" {
		rec.Domain = name
	}
	ns := make([]string, 0, len(rec.NameServers))
	for _, n := range rec.NameServers {
		ns = append(ns, n.NameServer)
	}
	return CreateResource(runtime, ResourceOvhcloudDomain, map[string]*llx.RawData{
		"__id":                      llx.StringData("domain/" + rec.Domain),
		"name":                      llx.StringData(rec.Domain),
		"state":                     llx.StringData(rec.State),
		"suspensionState":           llx.StringData(rec.SuspensionState),
		"transferLockStatus":        llx.StringData(rec.TransferLockStatus),
		"dnssecState":               llx.StringData(rec.DnssecState),
		"dnssecSupported":           llx.BoolData(rec.DnssecSupported),
		"nameServerType":            llx.StringData(rec.NameServerType),
		"nameServers":               llx.ArrayData(strSlice(ns), types.String),
		"renewalState":              llx.StringData(rec.RenewalState),
		"whoisObfuscationSupported": llx.BoolData(rec.OwoSupported),
		"offer":                     llx.StringData(rec.Offer),
		"urn":                       rec.IAM.urn(),
		"tags":                      rec.IAM.tags(),
		"expiresAt":                 rec.ExpirationDate.data(),
		"renewsAt":                  rec.RenewalDate.data(),
		"updatedAt":                 rec.LastUpdate.data(),
	})
}

func (r *mqlOvhcloudDomain) isTransferLocked() (bool, error) {
	return isTransferLocked(r.TransferLockStatus.Data), nil
}

// isTransferLocked reports whether a transfer lock status protects the
// domain now. A lock still being applied (`locking`) does not yet, and a
// registry without transfer locks (`unavailable`) never does.
func isTransferLocked(status string) bool {
	return status == "locked"
}

// dnsZone reads only this domain's zone. The zone name list (one call,
// shared with the root's dnsZones) tells whether OVHcloud hosts it, so a
// domain never triggers the detail read of every other zone.
func (r *mqlOvhcloudDomain) dnsZone() (*mqlOvhcloudDomainZone, error) {
	name := r.Name.Data
	if x, ok := r.MqlRuntime.Resources.Get(ResourceOvhcloudDomainZone + "\x00" + zoneID(name)); ok {
		return x.(*mqlOvhcloudDomainZone), nil
	}
	root, err := NewResource(r.MqlRuntime, ResourceOvhcloud, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	_, hosted, err := root.(*mqlOvhcloud).zoneNames()
	if err != nil {
		return nil, err
	}
	if !hosted[name] {
		setNull(&r.DnsZone)
		return nil, nil
	}
	z, err := newDomainZone(r.MqlRuntime, name)
	if err != nil {
		if isNotFoundErr(err) {
			// Deleted between the list and the read.
			setNull(&r.DnsZone)
			return nil, nil
		}
		return nil, err
	}
	return z.(*mqlOvhcloudDomainZone), nil
}

func zoneID(name string) string {
	return "zone/" + name
}

// zoneRecord is GET /domain/zone/{zoneName}.
type zoneRecord struct {
	Name            string       `json:"name"`
	DnssecSupported bool         `json:"dnssecSupported"`
	DnssecActivated bool         `json:"dnssecActivated"`
	HasDNSAnycast   bool         `json:"hasDnsAnycast"`
	NameServers     []string     `json:"nameServers"`
	LastUpdate      ovhTime      `json:"lastUpdate"`
	IAM             *iamMetadata `json:"iam"`
}

func newDomainZone(runtime *plugin.Runtime, name string) (plugin.Resource, error) {
	var rec zoneRecord
	if err := apiGet(runtime, "/domain/zone/"+esc(name), "dnsZone:apiovh:get", &rec); err != nil {
		return nil, err
	}
	if rec.Name == "" {
		rec.Name = name
	}
	return CreateResource(runtime, ResourceOvhcloudDomainZone, map[string]*llx.RawData{
		"__id":            llx.StringData(zoneID(rec.Name)),
		"name":            llx.StringData(rec.Name),
		"dnssecSupported": llx.BoolData(rec.DnssecSupported),
		"dnssecActivated": llx.BoolData(rec.DnssecActivated),
		"hasDnsAnycast":   llx.BoolData(rec.HasDNSAnycast),
		"nameServers":     llx.ArrayData(strSlice(rec.NameServers), types.String),
		"urn":             rec.IAM.urn(),
		"tags":            rec.IAM.tags(),
		"updatedAt":       rec.LastUpdate.data(),
	})
}

func (r *mqlOvhcloudDomainZone) dnssecStatus() (string, error) {
	var rec struct {
		Status string `json:"status"`
	}
	if err := apiGet(r.MqlRuntime, "/domain/zone/"+esc(r.Name.Data)+"/dnssec", "dnsZone:apiovh:dnssec/get", &rec); err != nil {
		if isNotFoundErr(err) {
			// The zone does not support DNSSEC.
			setNull(&r.DnssecStatus)
			return "", nil
		}
		return "", err
	}
	return rec.Status, nil
}

// zoneRecordRecord is GET /domain/zone/{zoneName}/record/{id}.
type zoneRecordRecord struct {
	ID        int64  `json:"id"`
	Zone      string `json:"zone"`
	SubDomain string `json:"subDomain"`
	FieldType string `json:"fieldType"`
	Target    string `json:"target"`
	TTL       *int64 `json:"ttl"`
}

func (r *mqlOvhcloudDomainZone) records() ([]any, error) {
	base := "/domain/zone/" + esc(r.Name.Data) + "/record"
	var ids []int64
	if err := apiGet(r.MqlRuntime, base, "dnsZone:apiovh:record/get", &ids); err != nil {
		return nil, err
	}
	zone := r.Name.Data
	return fetchEach(r.MqlRuntime, int64Strings(ids), func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		var rec zoneRecordRecord
		if err := apiGet(runtime, base+"/"+id, "dnsZone:apiovh:record/get", &rec); err != nil {
			return nil, err
		}
		return CreateResource(runtime, ResourceOvhcloudDomainZoneRecord, map[string]*llx.RawData{
			// Record ids are unique per zone.
			"__id":      llx.StringData("zoneRecord/" + zone + "/" + strconv.FormatInt(rec.ID, 10)),
			"id":        llx.IntData(rec.ID),
			"subDomain": llx.StringData(rec.SubDomain),
			"fieldType": llx.StringData(rec.FieldType),
			"target":    llx.StringData(rec.Target),
			"ttl":       llx.IntDataPtr(rec.TTL),
		})
	})
}
