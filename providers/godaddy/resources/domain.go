// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/godaddy/connection"
	"go.mondoo.com/mql/types"
)

// domainsPageSize is the page size requested from GET /v1/domains (the API
// accepts up to 1000).
const domainsPageSize = 1000

// recordsPageSize is the page size requested from the DNS records endpoint.
const recordsPageSize = 500

// maxPages guards every pagination walk against a server that never stops.
const maxPages = 10000

var errShopperRequired = errors.New("godaddy: this field needs the account's shopper id; set --shopper-id or GODADDY_SHOPPER_ID")

// domainSummary is one entry of GET /v1/domains. The authCode the API can
// include is deliberately not a field here, so it is never decoded, and the
// list call never asks for it. Contacts are not requested either.
type domainSummary struct {
	Domain                 string   `json:"domain"`
	DomainID               float64  `json:"domainId"`
	Status                 string   `json:"status"`
	CreatedAt              string   `json:"createdAt"`
	Expires                string   `json:"expires"`
	RenewAuto              bool     `json:"renewAuto"`
	Renewable              bool     `json:"renewable"`
	RenewDeadline          string   `json:"renewDeadline"`
	Locked                 bool     `json:"locked"`
	TransferProtected      bool     `json:"transferProtected"`
	TransferAwayEligibleAt string   `json:"transferAwayEligibleAt"`
	ExpirationProtected    bool     `json:"expirationProtected"`
	HoldRegistrar          bool     `json:"holdRegistrar"`
	Privacy                bool     `json:"privacy"`
	ExposeWhois            bool     `json:"exposeWhois"`
	NameServers            []string `json:"nameServers"`
}

// listDomains walks GET /v1/domains with the marker cursor: the marker is the
// last domain name of the previous page, and a short page ends the walk.
func listDomains(ctx context.Context, conn *connection.GodaddyConnection) ([]domainSummary, error) {
	var all []domainSummary
	marker := ""
	for page := 0; page < maxPages; page++ {
		q := url.Values{
			"limit":    {strconv.Itoa(domainsPageSize)},
			"includes": {"nameServers"},
		}
		if marker != "" {
			q.Set("marker", marker)
		}
		var batch []domainSummary
		if err := conn.Get(ctx, "/v1/domains", q, &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < domainsPageSize {
			return all, nil
		}
		next := batch[len(batch)-1].Domain
		if next == "" || next == marker {
			return nil, fmt.Errorf("godaddy: domain listing did not advance past marker %q", marker)
		}
		marker = next
	}
	return nil, fmt.Errorf("godaddy: domain listing exceeded %d pages", maxPages)
}

// parseTime reads a GoDaddy timestamp (RFC 3339). An empty or unparseable
// value is nil, which the schema reports as null rather than year 1.
func parseTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	return &t
}

func newDomainResource(runtime *plugin.Runtime, d *domainSummary) (*mqlGodaddyDomain, error) {
	nameServers := make([]any, 0, len(d.NameServers))
	for _, ns := range d.NameServers {
		nameServers = append(nameServers, ns)
	}
	res, err := CreateResource(runtime, "godaddy.domain", map[string]*llx.RawData{
		"__id":                   llx.StringData("godaddy.domain/" + d.Domain),
		"name":                   llx.StringData(d.Domain),
		"id":                     llx.IntData(int64(d.DomainID)),
		"status":                 llx.StringData(d.Status),
		"createdAt":              llx.TimeDataPtr(parseTime(d.CreatedAt)),
		"expiresAt":              llx.TimeDataPtr(parseTime(d.Expires)),
		"autoRenewEnabled":       llx.BoolData(d.RenewAuto),
		"renewable":              llx.BoolData(d.Renewable),
		"renewDeadlineAt":        llx.TimeDataPtr(parseTime(d.RenewDeadline)),
		"locked":                 llx.BoolData(d.Locked),
		"transferProtected":      llx.BoolData(d.TransferProtected),
		"transferAwayEligibleAt": llx.TimeDataPtr(parseTime(d.TransferAwayEligibleAt)),
		"expirationProtected":    llx.BoolData(d.ExpirationProtected),
		"onRegistrarHold":        llx.BoolData(d.HoldRegistrar),
		"privacyEnabled":         llx.BoolData(d.Privacy),
		"whoisEmailExposed":      llx.BoolData(d.ExposeWhois),
		"nameServers":            llx.ArrayData(nameServers, types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGodaddyDomain), nil
}

// initGodaddyDomain resolves a domain by name through the cached domain list,
// so `godaddy.domain(name: "example.com")` costs no request beyond the
// listing. A name the account does not hold is a not-found error.
func initGodaddyDomain(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	var name string
	if a := args["name"]; a != nil {
		name, _ = a.Value.(string)
	}
	if name == "" {
		return nil, nil, errors.New("godaddy.domain requires a name")
	}
	obj, err := CreateResource(runtime, "godaddy", nil)
	if err != nil {
		return nil, nil, err
	}
	domains := obj.(*mqlGodaddy).GetDomains()
	if domains.Error != nil {
		return nil, nil, domains.Error
	}
	if d := findDomain(domains.Data, name); d != nil {
		return nil, d, nil
	}
	return nil, nil, fmt.Errorf("godaddy.domain with name %q not found", name)
}

// findDomain returns the listed domain with the given name. Domain names are
// case-insensitive and may be written with a trailing dot.
func findDomain(domains []any, name string) *mqlGodaddyDomain {
	want := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	for _, it := range domains {
		d, ok := it.(*mqlGodaddyDomain)
		if ok && strings.ToLower(d.Name.Data) == want {
			return d
		}
	}
	return nil
}

func (r *mqlGodaddyDomain) id() (string, error) {
	return "godaddy.domain/" + r.Name.Data, nil
}

// isGodaddyNameServer reports whether a host is a GoDaddy DNS server.
func isGodaddyNameServer(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "domaincontrol.com" || strings.HasSuffix(h, ".domaincontrol.com")
}

// usesGodaddyDNS is true when there is at least one name server and all of
// them are GoDaddy DNS hosts.
func usesGodaddyDNS(nameServers []string) bool {
	if len(nameServers) == 0 {
		return false
	}
	for _, ns := range nameServers {
		if !isGodaddyNameServer(ns) {
			return false
		}
	}
	return true
}

func (r *mqlGodaddyDomain) usesGodaddyDns() (bool, error) {
	ns := make([]string, 0, len(r.NameServers.Data))
	for _, v := range r.NameServers.Data {
		if s, ok := v.(string); ok {
			ns = append(ns, s)
		}
	}
	return usesGodaddyDNS(ns), nil
}

// dnssecRecord is one DS record of the v2 domain detail.
type dnssecRecord struct {
	Algorithm  string `json:"algorithm"`
	KeyTag     int64  `json:"keyTag"`
	DigestType string `json:"digestType"`
	Digest     string `json:"digest"`
	Flags      string `json:"flags"`
}

// domainDetailV2 is the part of GET /v2/customers/{customerId}/domains/{domain}
// this provider reads. Contacts and the authCode are not decoded.
type domainDetailV2 struct {
	Domain              string         `json:"domain"`
	DNSSECRecords       []dnssecRecord `json:"dnssecRecords"`
	RegistryStatusCodes []string       `json:"registryStatusCodes"`
}

type mqlGodaddyDomainInternal struct {
	detailLock    sync.Mutex
	detailFetched bool
	detail        *domainDetailV2
	detailErr     error
}

func getDomainDetailV2(ctx context.Context, conn *connection.GodaddyConnection, customerID, domain string) (*domainDetailV2, error) {
	var res domainDetailV2
	q := url.Values{"includes": {"dnssecRecords,registryStatusCodes"}}
	path := "/v2/customers/" + url.PathEscape(customerID) + "/domains/" + url.PathEscape(domain)
	if err := conn.Get(ctx, path, q, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (r *mqlGodaddyDomain) fetchDetail() (*domainDetailV2, error) {
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailFetched {
		return r.detail, r.detailErr
	}
	conn := r.MqlRuntime.Connection.(*connection.GodaddyConnection)
	cid, err := customerID(r.MqlRuntime)
	if err == nil {
		r.detail, err = getDomainDetailV2(context.Background(), conn, cid, r.Name.Data)
	}
	r.detailErr = err
	r.detailFetched = true
	return r.detail, r.detailErr
}

func (r *mqlGodaddyDomain) registryStatusCodes() ([]any, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(d.RegistryStatusCodes))
	for _, c := range d.RegistryStatusCodes {
		res = append(res, c)
	}
	return res, nil
}

func dnssecRecordsToDicts(recs []dnssecRecord) []any {
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		res = append(res, map[string]any{
			"keyTag":     rec.KeyTag,
			"algorithm":  rec.Algorithm,
			"digestType": rec.DigestType,
			"digest":     rec.Digest,
			"flags":      rec.Flags,
		})
	}
	return res
}

func (r *mqlGodaddyDomain) dnssecRecords() ([]any, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return dnssecRecordsToDicts(d.DNSSECRecords), nil
}

func (r *mqlGodaddyDomain) dnssecEnabled() (bool, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return false, err
	}
	return len(d.DNSSECRecords) > 0, nil
}

// domainForward is one entry of the forwarding endpoint.
type domainForward struct {
	FQDN string `json:"fqdn"`
	Type string `json:"type"`
	URL  string `json:"url"`
}

// getForwards reads the forwarding rules of a domain and its subdomains. A 404
// is the API's answer for a domain without forwarding, so it is an empty list.
func getForwards(ctx context.Context, conn *connection.GodaddyConnection, customerID, domain string) ([]domainForward, error) {
	var res []domainForward
	q := url.Values{"includeSubs": {"true"}}
	path := "/v2/customers/" + url.PathEscape(customerID) + "/domains/forwards/" + url.PathEscape(domain)
	if err := conn.Get(ctx, path, q, &res); err != nil {
		if connection.IsNotFound(err) {
			return []domainForward{}, nil
		}
		return nil, err
	}
	return res, nil
}

func (r *mqlGodaddyDomain) forwards() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.GodaddyConnection)
	cid, err := customerID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list, err := getForwards(context.Background(), conn, cid, r.Name.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, f := range list {
		obj, err := CreateResource(r.MqlRuntime, "godaddy.domain.forward", map[string]*llx.RawData{
			"__id": llx.StringData("godaddy.domain.forward/" + r.Name.Data + "/" + f.FQDN),
			"fqdn": llx.StringData(f.FQDN),
			"type": llx.StringData(f.Type),
			"url":  llx.StringData(f.URL),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// dnsRecord is one entry of GET /v1/domains/{domain}/records.
type dnsRecord struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Data     string `json:"data"`
	TTL      int64  `json:"ttl"`
	Priority int64  `json:"priority"`
	Weight   int64  `json:"weight"`
	Port     int64  `json:"port"`
	Service  string `json:"service"`
	Protocol string `json:"protocol"`
}

// Record types that carry a priority, and those that carry a weight and a
// port. Other types read null for these fields rather than a fabricated 0.
var (
	recordPriorityTypes = []string{"MX", "SRV"}
	recordSrvTypes      = []string{"SRV"}
)

// recordInt reports an SRV or MX discriminator, or null when the record type
// does not have it.
func recordInt(recType string, kinds []string, v int64) *llx.RawData {
	if !slices.Contains(kinds, strings.ToUpper(recType)) {
		return llx.NilData
	}
	return llx.IntData(v)
}

// recordID identifies a record within its domain. A zone may hold several
// records of one type and name (round-robin A records, several MX hosts), so
// the value and the SRV and MX discriminators are part of it.
func recordID(domain string, rec dnsRecord) string {
	return strings.Join([]string{
		"godaddy.domain.record", domain, rec.Type, rec.Name, rec.Data,
		strconv.FormatInt(rec.Priority, 10), strconv.FormatInt(rec.Weight, 10),
		strconv.FormatInt(rec.Port, 10), rec.Service, rec.Protocol,
	}, "/")
}

// listRecords walks the records endpoint with offset and limit. A short page
// ends the walk; a page identical to the previous one means the server
// ignores the offset, which would otherwise repeat records forever.
func listRecords(ctx context.Context, conn *connection.GodaddyConnection, domain string) ([]dnsRecord, error) {
	var all []dnsRecord
	var prevFirst string
	path := "/v1/domains/" + url.PathEscape(domain) + "/records"
	for page := 0; page < maxPages; page++ {
		q := url.Values{
			"offset": {strconv.Itoa(page * recordsPageSize)},
			"limit":  {strconv.Itoa(recordsPageSize)},
		}
		var batch []dnsRecord
		if err := conn.Get(ctx, path, q, &batch); err != nil {
			return nil, err
		}
		if len(batch) > 0 {
			first := recordID(domain, batch[0])
			if page > 0 && first == prevFirst {
				return nil, fmt.Errorf("godaddy: DNS record listing for %s did not advance past offset %d", domain, page*recordsPageSize)
			}
			prevFirst = first
		}
		all = append(all, batch...)
		if len(batch) < recordsPageSize {
			return all, nil
		}
	}
	return nil, fmt.Errorf("godaddy: DNS record listing for %s exceeded %d pages", domain, maxPages)
}

func (r *mqlGodaddyDomain) records() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.GodaddyConnection)
	list, err := listRecords(context.Background(), conn, r.Name.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, rec := range list {
		obj, err := CreateResource(r.MqlRuntime, "godaddy.domain.record", map[string]*llx.RawData{
			"__id":     llx.StringData(recordID(r.Name.Data, rec)),
			"type":     llx.StringData(rec.Type),
			"name":     llx.StringData(rec.Name),
			"data":     llx.StringData(rec.Data),
			"ttl":      llx.IntData(rec.TTL),
			"priority": recordInt(rec.Type, recordPriorityTypes, rec.Priority),
			"weight":   recordInt(rec.Type, recordSrvTypes, rec.Weight),
			"port":     recordInt(rec.Type, recordSrvTypes, rec.Port),
			"service":  llx.StringData(rec.Service),
			"protocol": llx.StringData(rec.Protocol),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}
