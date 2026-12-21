// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/nextdns/connection"
)

// analyticsWindow is the period every analytics field covers, in the API's
// relative time syntax.
const analyticsWindow = "-30d"

// maxAnalyticsPages bounds an analytics walk against a server that keeps
// handing out cursors. At 1000 rows a page it is far beyond any real profile.
const maxAnalyticsPages = 100

type analyticsResponse struct {
	Data json.RawMessage `json:"data"`
	Meta struct {
		Pagination struct {
			Cursor string `json:"cursor"`
		} `json:"pagination"`
	} `json:"meta"`
}

// analyticsGetter fetches one API path into out; the connection's Get in
// production, a stub in tests.
type analyticsGetter func(ctx context.Context, path string, out any) error

// topAnalyticsLimit is how many rows the top-N breakdowns (domains, client
// IPs) read: one page at the API's largest page size. A busy profile queries
// far more distinct domains than any check needs, so these lists stop at the
// most queried ones rather than walking every page.
const topAnalyticsLimit = 1000

// analyticsPath builds the request path of one analytics page for the last 30
// days. params carries breakdown-specific filters such as status or type.
func analyticsPath(profileID, breakdown string, params url.Values, limit int, cursor string) string {
	q := url.Values{}
	for k, v := range params {
		q[k] = v
	}
	q.Set("from", analyticsWindow)
	q.Set("limit", strconv.Itoa(limit))
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	return "/profiles/" + url.PathEscape(profileID) + "/analytics/" + breakdown + "?" + q.Encode()
}

// analyticsPage fetches and decodes one analytics page, returning its rows
// and the cursor of the next page ("" on the last one).
func analyticsPage[T any](get analyticsGetter, path, breakdown string) ([]T, string, error) {
	var resp analyticsResponse
	if err := get(context.Background(), path, &resp); err != nil {
		return nil, "", err
	}
	var page []T
	if len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, &page); err != nil {
			return nil, "", fmt.Errorf("nextdns analytics %s: %w", breakdown, err)
		}
	}
	return page, resp.Meta.Pagination.Cursor, nil
}

// analyticsRows walks every page of one analytics breakdown for the last 30
// days and decodes the rows into T.
func analyticsRows[T any](get analyticsGetter, profileID, breakdown string, params url.Values) ([]T, error) {
	var (
		rows   []T
		cursor string
		seen   = map[string]struct{}{}
	)
	for range maxAnalyticsPages {
		page, next, err := analyticsPage[T](get, analyticsPath(profileID, breakdown, params, 1000, cursor), breakdown)
		if err != nil {
			return nil, err
		}
		rows = append(rows, page...)

		if next == "" {
			return rows, nil
		}
		if _, repeated := seen[next]; repeated {
			return nil, fmt.Errorf("nextdns analytics %s returned a repeated pagination cursor; the breakdown is incomplete", breakdown)
		}
		seen[next] = struct{}{}
		cursor = next
	}
	return nil, fmt.Errorf("nextdns analytics %s did not finish within %d pages; the breakdown is incomplete", breakdown, maxAnalyticsPages)
}

// analyticsTopRows reads the first page of one analytics breakdown, which the
// API orders by query count, so it holds the limit most queried rows.
func analyticsTopRows[T any](get analyticsGetter, profileID, breakdown string, params url.Values, limit int) ([]T, error) {
	rows, _, err := analyticsPage[T](get, analyticsPath(profileID, breakdown, params, limit, ""), breakdown)
	return rows, err
}

type statusRow struct {
	Status  string `json:"status"`
	Queries int64  `json:"queries"`
}

type encryptionRow struct {
	Encrypted bool  `json:"encrypted"`
	Queries   int64 `json:"queries"`
}

type protocolRow struct {
	Protocol string `json:"protocol"`
	Queries  int64  `json:"queries"`
}

type dnssecRow struct {
	Validated bool  `json:"validated"`
	Queries   int64 `json:"queries"`
}

type ipVersionRow struct {
	Version int   `json:"version"`
	Queries int64 `json:"queries"`
}

type deviceRow struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Model   string `json:"model"`
	LocalIP string `json:"localIp"`
	Queries int64  `json:"queries"`
}

type reasonRow struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Queries int64  `json:"queries"`
}

// boolSplit sums query counts into the true and false sides of a boolean
// breakdown (encryption, DNSSEC). A side with no row reads 0.
func boolSplit[T any](rows []T, side func(T) (bool, int64)) (yes, no int64) {
	for _, r := range rows {
		b, n := side(r)
		if b {
			yes += n
		} else {
			no += n
		}
	}
	return yes, no
}

// countsByKey turns breakdown rows into a map of key to query count, adding
// up rows that share a key.
func countsByKey[T any](rows []T, kv func(T) (string, int64)) map[string]any {
	out := make(map[string]any, len(rows))
	for _, r := range rows {
		k, n := kv(r)
		prev, _ := out[k].(int64)
		out[k] = prev + n
	}
	return out
}

func deviceArgs(profileID string, d deviceRow) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":    llx.StringData(profileID + "/device/" + d.ID),
		"id":      llx.StringData(d.ID),
		"name":    llx.StringData(d.Name),
		"model":   llx.StringData(d.Model),
		"localIp": llx.StringData(d.LocalIP),
		"queries": llx.IntData(d.Queries),
	}
}

func reasonArgs(profileID string, r reasonRow) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":    llx.StringData(profileID + "/blockReason/" + r.ID),
		"id":      llx.StringData(r.ID),
		"name":    llx.StringData(r.Name),
		"queries": llx.IntData(r.Queries),
	}
}

type domainRow struct {
	Domain  string `json:"domain"`
	Root    string `json:"root"`
	Tracker string `json:"tracker"`
	Queries int64  `json:"queries"`
}

type clientIPRow struct {
	IP      string `json:"ip"`
	Queries int64  `json:"queries"`
	Network *struct {
		Cellular *bool   `json:"cellular"`
		VPN      *bool   `json:"vpn"`
		ISP      *string `json:"isp"`
		ASN      *int64  `json:"asn"`
	} `json:"network"`
	Geo *struct {
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
	} `json:"geo"`
}

type destinationCountryRow struct {
	Code    string   `json:"code"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	Queries int64    `json:"queries"`
}

type destinationCompanyRow struct {
	Company string `json:"company"`
	Queries int64  `json:"queries"`
}

type queryTypeRow struct {
	Type    int    `json:"type"`
	Name    string `json:"name"`
	Queries int64  `json:"queries"`
}

// queryTypeKey names a record type the way NextDNS does, falling back to its
// number when the API sends no name.
func queryTypeKey(r queryTypeRow) string {
	if r.Name != "" {
		return r.Name
	}
	return strconv.Itoa(r.Type)
}

// domainArgs builds a domain row. variant separates the lists a domain can
// appear in with different counts (all queries, blocked queries).
func domainArgs(profileID, variant string, d domainRow) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":       llx.StringData(profileID + "/" + variant + "/" + d.Domain),
		"name":       llx.StringData(d.Domain),
		"rootDomain": llx.StringData(d.Root),
		"tracker":    llx.StringData(d.Tracker),
		"queries":    llx.IntData(d.Queries),
	}
}

func clientIPArgs(profileID string, r clientIPRow) map[string]*llx.RawData {
	var (
		cellular, vpn *bool
		isp           *string
		asn           *int64
		country, code string
	)
	if n := r.Network; n != nil {
		cellular, vpn, isp, asn = n.Cellular, n.VPN, n.ISP, n.ASN
	}
	if g := r.Geo; g != nil {
		country, code = g.Country, g.CountryCode
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData(profileID + "/clientIp/" + r.IP),
		"ip":          llx.StringData(r.IP),
		"queries":     llx.IntData(r.Queries),
		"cellular":    llx.BoolDataPtr(cellular),
		"vpn":         llx.BoolDataPtr(vpn),
		"isp":         llx.StringDataPtr(isp),
		"asn":         llx.IntDataPtr(asn),
		"country":     llx.StringData(country),
		"countryCode": llx.StringData(code),
	}
}

func destinationCountryArgs(profileID string, r destinationCountryRow) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":    llx.StringData(profileID + "/destinationCountry/" + r.Code),
		"code":    llx.StringData(r.Code),
		"name":    llx.StringData(r.Name),
		"domains": strArray(r.Domains),
		"queries": llx.IntData(r.Queries),
	}
}

type mqlNextdnsProfileAnalyticsInternal struct {
	cacheProfileID string

	encryptionOnce sync.Once
	encrypted      int64
	unencrypted    int64
	encryptionErr  error

	dnssecOnce  sync.Once
	validated   int64
	unvalidated int64
	dnssecErr   error
}

func (r *mqlNextdnsProfile) analytics() (*mqlNextdnsProfileAnalytics, error) {
	res, err := CreateResource(r.MqlRuntime, "nextdns.profileAnalytics", map[string]*llx.RawData{
		"__id": llx.StringData(r.Id.Data + "/analytics"),
	})
	if err != nil {
		return nil, err
	}
	a := res.(*mqlNextdnsProfileAnalytics)
	a.cacheProfileID = r.Id.Data
	return a, nil
}

func (a *mqlNextdnsProfileAnalytics) get() analyticsGetter {
	return a.MqlRuntime.Connection.(*connection.NextdnsConnection).Get
}

func (a *mqlNextdnsProfileAnalytics) queriesByStatus() (map[string]any, error) {
	rows, err := analyticsRows[statusRow](a.get(), a.cacheProfileID, "status", nil)
	if err != nil {
		return nil, err
	}
	return countsByKey(rows, func(r statusRow) (string, int64) { return r.Status, r.Queries }), nil
}

func (a *mqlNextdnsProfileAnalytics) loadEncryption() error {
	a.encryptionOnce.Do(func() {
		rows, err := analyticsRows[encryptionRow](a.get(), a.cacheProfileID, "encryption", nil)
		if err != nil {
			a.encryptionErr = err
			return
		}
		a.encrypted, a.unencrypted = boolSplit(rows, func(r encryptionRow) (bool, int64) { return r.Encrypted, r.Queries })
	})
	return a.encryptionErr
}

func (a *mqlNextdnsProfileAnalytics) encryptedQueries() (int64, error) {
	if err := a.loadEncryption(); err != nil {
		return 0, err
	}
	return a.encrypted, nil
}

func (a *mqlNextdnsProfileAnalytics) unencryptedQueries() (int64, error) {
	if err := a.loadEncryption(); err != nil {
		return 0, err
	}
	return a.unencrypted, nil
}

func (a *mqlNextdnsProfileAnalytics) queriesByProtocol() (map[string]any, error) {
	rows, err := analyticsRows[protocolRow](a.get(), a.cacheProfileID, "protocols", nil)
	if err != nil {
		return nil, err
	}
	return countsByKey(rows, func(r protocolRow) (string, int64) { return r.Protocol, r.Queries }), nil
}

func (a *mqlNextdnsProfileAnalytics) loadDNSSEC() error {
	a.dnssecOnce.Do(func() {
		rows, err := analyticsRows[dnssecRow](a.get(), a.cacheProfileID, "dnssec", nil)
		if err != nil {
			a.dnssecErr = err
			return
		}
		a.validated, a.unvalidated = boolSplit(rows, func(r dnssecRow) (bool, int64) { return r.Validated, r.Queries })
	})
	return a.dnssecErr
}

func (a *mqlNextdnsProfileAnalytics) dnssecValidatedQueries() (int64, error) {
	if err := a.loadDNSSEC(); err != nil {
		return 0, err
	}
	return a.validated, nil
}

func (a *mqlNextdnsProfileAnalytics) dnssecUnvalidatedQueries() (int64, error) {
	if err := a.loadDNSSEC(); err != nil {
		return 0, err
	}
	return a.unvalidated, nil
}

func (a *mqlNextdnsProfileAnalytics) queriesByIpVersion() (map[string]any, error) {
	rows, err := analyticsRows[ipVersionRow](a.get(), a.cacheProfileID, "ipVersions", nil)
	if err != nil {
		return nil, err
	}
	return countsByKey(rows, func(r ipVersionRow) (string, int64) { return strconv.Itoa(r.Version), r.Queries }), nil
}

func (a *mqlNextdnsProfileAnalytics) devices() ([]any, error) {
	rows, err := analyticsRows[deviceRow](a.get(), a.cacheProfileID, "devices", nil)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(rows))
	for _, d := range rows {
		res, err := CreateResource(a.MqlRuntime, "nextdns.profileDevice", deviceArgs(a.cacheProfileID, d))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (a *mqlNextdnsProfileAnalytics) blockReasons() ([]any, error) {
	rows, err := analyticsRows[reasonRow](a.get(), a.cacheProfileID, "reasons", nil)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(rows))
	for _, r := range rows {
		res, err := CreateResource(a.MqlRuntime, "nextdns.profileBlockReason", reasonArgs(a.cacheProfileID, r))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// createRows turns decoded rows into resources of one type.
func createRows[T any](a *mqlNextdnsProfileAnalytics, resource string, rows []T, args func(T) map[string]*llx.RawData) ([]any, error) {
	out := make([]any, 0, len(rows))
	for _, r := range rows {
		res, err := CreateResource(a.MqlRuntime, resource, args(r))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (a *mqlNextdnsProfileAnalytics) domains(variant string, params url.Values) ([]any, error) {
	rows, err := analyticsTopRows[domainRow](a.get(), a.cacheProfileID, "domains", params, topAnalyticsLimit)
	if err != nil {
		return nil, err
	}
	return createRows(a, "nextdns.profileDomain", rows, func(d domainRow) map[string]*llx.RawData {
		return domainArgs(a.cacheProfileID, variant, d)
	})
}

func (a *mqlNextdnsProfileAnalytics) topDomains() ([]any, error) {
	return a.domains("domain", nil)
}

func (a *mqlNextdnsProfileAnalytics) topBlockedDomains() ([]any, error) {
	return a.domains("blockedDomain", url.Values{"status": {"blocked"}})
}

func (a *mqlNextdnsProfileAnalytics) clientIps() ([]any, error) {
	rows, err := analyticsTopRows[clientIPRow](a.get(), a.cacheProfileID, "ips", nil, topAnalyticsLimit)
	if err != nil {
		return nil, err
	}
	return createRows(a, "nextdns.profileClientIp", rows, func(r clientIPRow) map[string]*llx.RawData {
		return clientIPArgs(a.cacheProfileID, r)
	})
}

func (a *mqlNextdnsProfileAnalytics) destinationCountries() ([]any, error) {
	rows, err := analyticsRows[destinationCountryRow](a.get(), a.cacheProfileID, "destinations", url.Values{"type": {"countries"}})
	if err != nil {
		return nil, err
	}
	return createRows(a, "nextdns.profileDestinationCountry", rows, func(r destinationCountryRow) map[string]*llx.RawData {
		return destinationCountryArgs(a.cacheProfileID, r)
	})
}

func (a *mqlNextdnsProfileAnalytics) queriesByDestinationCompany() (map[string]any, error) {
	rows, err := analyticsRows[destinationCompanyRow](a.get(), a.cacheProfileID, "destinations", url.Values{"type": {"gafam"}})
	if err != nil {
		return nil, err
	}
	return countsByKey(rows, func(r destinationCompanyRow) (string, int64) { return r.Company, r.Queries }), nil
}

func (a *mqlNextdnsProfileAnalytics) queriesByQueryType() (map[string]any, error) {
	rows, err := analyticsRows[queryTypeRow](a.get(), a.cacheProfileID, "queryTypes", nil)
	if err != nil {
		return nil, err
	}
	return countsByKey(rows, func(r queryTypeRow) (string, int64) { return queryTypeKey(r), r.Queries }), nil
}
