// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/inwx/connection"
)

// zoneRecord is one entry of nameserver.list.
type zoneRecord struct {
	RoID     connection.Int    `json:"roId"`
	Domain   connection.String `json:"domain"`
	Type     connection.String `json:"type"`
	MasterIP connection.String `json:"masterIp"`
}

func listZones(ctx context.Context, c caller) ([]zoneRecord, error) {
	return listPaged[zoneRecord](ctx, c, "nameserver.list", nil, "domains")
}

func (r *mqlInwx) dnsZones() ([]any, error) {
	list, err := listZones(context.Background(), conn(r.MqlRuntime))
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, z := range list {
		obj, err := CreateResource(r.MqlRuntime, "inwx.dnsZone", map[string]*llx.RawData{
			"__id":     llx.StringData("inwx.dnsZone/" + strconv.FormatInt(int64(z.RoID), 10)),
			"id":       llx.IntData(int64(z.RoID)),
			"domain":   llx.StringData(string(z.Domain)),
			"type":     llx.StringData(string(z.Type)),
			"masterIp": stringOrNull(z.MasterIP),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// findZone returns the listed zone for any of the given domain names.
func findZone(zones []any, names ...string) *mqlInwxDnsZone {
	for _, it := range zones {
		z, ok := it.(*mqlInwxDnsZone)
		if !ok {
			continue
		}
		for _, n := range names {
			if n != "" && normalizeDomain(z.Domain.Data) == normalizeDomain(n) {
				return z
			}
		}
	}
	return nil
}

// nameserverRecord is one record of nameserver.info.
type nameserverRecord struct {
	ID              connection.String `json:"id"`
	Name            connection.String `json:"name"`
	Type            connection.String `json:"type"`
	Content         connection.String `json:"content"`
	TTL             *connection.Int   `json:"ttl"`
	Prio            *connection.Int   `json:"prio"`
	URLRedirectType connection.String `json:"urlRedirectType"`
	URLAppend       connection.Bool   `json:"urlAppend"`
}

type nameserverInfoResponse struct {
	RoID   connection.Int    `json:"roId"`
	Domain connection.String `json:"domain"`
	Record json.RawMessage   `json:"record"`
}

// getZoneRecords reads every record of a zone. nameserver.info is not paged.
func getZoneRecords(ctx context.Context, c caller, zoneID int64) ([]nameserverRecord, error) {
	var res nameserverInfoResponse
	if err := c.Call(ctx, "nameserver.info", map[string]any{"roId": zoneID}, &res); err != nil {
		return nil, err
	}
	if isEmptyJSON(res.Record) {
		return nil, nil
	}
	var records []nameserverRecord
	if err := json.Unmarshal(res.Record, &records); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("inwx nameserver.info response does not parse: %w", err))
	}
	return records, nil
}

// hasPriority reports whether a record type carries a priority. For other
// types INWX still answers prio, as 0, which is no value.
func hasPriority(recordType string) bool {
	switch strings.ToUpper(recordType) {
	case "MX", "SRV", "URI":
		return true
	}
	return false
}

func recordArgs(zoneID int64, rec *nameserverRecord) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":            llx.StringData("inwx.dnsZone.record/" + strconv.FormatInt(zoneID, 10) + "/" + string(rec.ID)),
		"id":              llx.StringData(string(rec.ID)),
		"name":            llx.StringData(string(rec.Name)),
		"type":            llx.StringData(string(rec.Type)),
		"content":         llx.StringData(string(rec.Content)),
		"ttl":             llx.IntDataPtr(intPtr(rec.TTL)),
		"priority":        llx.NilData,
		"urlRedirectType": llx.NilData,
		"urlAppend":       llx.NilData,
	}
	if hasPriority(string(rec.Type)) {
		args["priority"] = llx.IntDataPtr(intPtr(rec.Prio))
	}
	if strings.EqualFold(string(rec.Type), "URL") {
		args["urlRedirectType"] = stringOrNull(rec.URLRedirectType)
		args["urlAppend"] = llx.BoolDataPtr(rec.URLAppend.Ptr())
	}
	return args
}

func (r *mqlInwxDnsZone) records() ([]any, error) {
	list, err := getZoneRecords(context.Background(), conn(r.MqlRuntime), r.Id.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for i := range list {
		obj, err := CreateResource(r.MqlRuntime, "inwx.dnsZone.record", recordArgs(r.Id.Data, &list[i]))
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}
