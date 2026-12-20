// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"go.mondoo.com/mql/llx"
)

func (r *mqlLinode) domains() ([]any, error) {
	domains, err := conn(r.MqlRuntime).Client().ListDomains(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeDomains)
	}
	out := make([]any, 0, len(domains))
	for i := range domains {
		d := domains[i]
		res, err := CreateResource(r.MqlRuntime, "linode.domain", map[string]*llx.RawData{
			"__id":           llx.StringData(fmt.Sprintf("linode.domain/%d", d.ID)),
			"id":             llx.IntData(d.ID),
			"domain":         llx.StringData(d.Domain),
			"type":           llx.StringData(string(d.Type)),
			"status":         llx.StringData(string(d.Status)),
			"description":    llx.StringData(d.Description),
			"soaEmail":       llx.StringData(d.SOAEmail),
			"masterIps":      strArrayData(d.MasterIPs),
			"axfrIps":        strArrayData(d.AXfrIPs),
			"ttlSeconds":     llx.IntData(d.TTLSec),
			"retrySeconds":   llx.IntData(d.RetrySec),
			"expireSeconds":  llx.IntData(d.ExpireSec),
			"refreshSeconds": llx.IntData(d.RefreshSec),
			"tags":           strArrayData(d.Tags),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlLinodeDomain) id() (string, error) {
	return fmt.Sprintf("linode.domain/%d", r.Id.Data), nil
}

func (r *mqlLinodeDomain) records() ([]any, error) {
	records, err := conn(r.MqlRuntime).Client().ListDomainRecords(ctx(), int(r.Id.Data), allPages())
	if err != nil {
		return nil, classifyError(err, scopeDomains)
	}
	out := make([]any, 0, len(records))
	for i := range records {
		rec := records[i]
		res, err := CreateResource(r.MqlRuntime, "linode.domain.record", map[string]*llx.RawData{
			"__id":       llx.StringData(domainRecordID(r.Id.Data, int64(rec.ID))),
			"id":         llx.IntData(rec.ID),
			"name":       llx.StringData(rec.Name),
			"type":       llx.StringData(string(rec.Type)),
			"target":     llx.StringData(rec.Target),
			"priority":   llx.IntData(rec.Priority),
			"weight":     llx.IntData(rec.Weight),
			"port":       llx.IntData(rec.Port),
			"service":    llx.StringDataPtr(rec.Service),
			"protocol":   llx.StringDataPtr(rec.Protocol),
			"tag":        llx.StringDataPtr(rec.Tag),
			"ttlSeconds": llx.IntData(rec.TTLSec),
			"createdAt":  llx.TimeDataPtr(rec.Created),
			"updatedAt":  llx.TimeDataPtr(rec.Updated),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlLinodeDomainRecord).cacheDomainID = r.Id.Data
		out = append(out, res)
	}
	return out, nil
}

type mqlLinodeDomainRecordInternal struct {
	cacheDomainID int64
}

// domainRecordID is the cache id of a DNS record, scoped by its domain.
func domainRecordID(domainID, recordID int64) string {
	return fmt.Sprintf("linode.domain/%d/record/%d", domainID, recordID)
}

func (r *mqlLinodeDomainRecord) id() (string, error) {
	return domainRecordID(r.cacheDomainID, r.Id.Data), nil
}
