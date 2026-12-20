// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/inwx/connection"
	"go.mondoo.com/mql/types"
)

// domainRecord is one entry of domain.list. The transfer authorization code
// and the contact details are not decoded.
type domainRecord struct {
	RoID               connection.Int      `json:"roId"`
	Domain             connection.String   `json:"domain"`
	DomainAce          connection.String   `json:"domain-ace"`
	Period             connection.String   `json:"period"`
	CrDate             connection.String   `json:"crDate"`
	ExDate             connection.String   `json:"exDate"`
	UpDate             connection.String   `json:"upDate"`
	ReDate             connection.String   `json:"reDate"`
	TransferLock       connection.Bool     `json:"transferLock"`
	Status             connection.String   `json:"status"`
	RenewalMode        connection.String   `json:"renewalMode"`
	TransferMode       connection.String   `json:"transferMode"`
	Registrant         *connection.Int     `json:"registrant"`
	Admin              *connection.Int     `json:"admin"`
	Tech               *connection.Int     `json:"tech"`
	Billing            *connection.Int     `json:"billing"`
	NS                 []connection.String `json:"ns"`
	NoDelegation       connection.Bool     `json:"noDelegation"`
	ExtData            json.RawMessage     `json:"extData"`
	VerificationStatus connection.String   `json:"verificationStatus"`
}

// whoisProtection reads the WHOIS-PROTECTION setting from the domain's extra
// data. It is nil when the domain does not carry the setting.
func (d *domainRecord) whoisProtection() *bool {
	ext := decodeObject(d.ExtData)
	raw, ok := ext["WHOIS-PROTECTION"]
	if !ok {
		return nil
	}
	var b connection.Bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil
	}
	return b.Ptr()
}

// delegated inverts noDelegation; nil when the domain does not report it.
func (d *domainRecord) delegated() *bool {
	if !d.NoDelegation.Valid {
		return nil
	}
	v := !d.NoDelegation.Value
	return &v
}

// autoRenew is true for the AUTORENEW renewal mode; nil when the domain has
// no renewal mode.
func (d *domainRecord) autoRenew() *bool {
	if d.RenewalMode == "" {
		return nil
	}
	v := strings.EqualFold(string(d.RenewalMode), "AUTORENEW")
	return &v
}

func listDomains(ctx context.Context, c caller) ([]domainRecord, error) {
	return listPaged[domainRecord](ctx, c, "domain.list", nil, "domain")
}

// normalizeDomain lower-cases a domain name and drops a trailing dot, so
// names compare the way DNS compares them.
func normalizeDomain(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

type mqlInwxDomainInternal struct {
	cacheRegistrant *int64
	cacheAdmin      *int64
	cacheTech       *int64
	cacheBilling    *int64
}

func newDomainResource(runtime *plugin.Runtime, d *domainRecord) (*mqlInwxDomain, error) {
	nameServers := make([]any, 0, len(d.NS))
	for _, ns := range d.NS {
		nameServers = append(nameServers, string(ns))
	}
	res, err := CreateResource(runtime, "inwx.domain", map[string]*llx.RawData{
		"__id":               llx.StringData("inwx.domain/" + normalizeDomain(string(d.Domain))),
		"name":               llx.StringData(string(d.Domain)),
		"aceName":            llx.StringData(string(d.DomainAce)),
		"id":                 llx.IntData(int64(d.RoID)),
		"status":             llx.StringData(string(d.Status)),
		"period":             llx.StringData(string(d.Period)),
		"createdAt":          llx.TimeDataPtr(connection.ParseTime(string(d.CrDate))),
		"expiresAt":          llx.TimeDataPtr(connection.ParseTime(string(d.ExDate))),
		"updatedAt":          llx.TimeDataPtr(connection.ParseTime(string(d.UpDate))),
		"renewalAt":          llx.TimeDataPtr(connection.ParseTime(string(d.ReDate))),
		"renewalMode":        llx.StringData(string(d.RenewalMode)),
		"autoRenewEnabled":   llx.BoolDataPtr(d.autoRenew()),
		"transferLocked":     llx.BoolDataPtr(d.TransferLock.Ptr()),
		"transferMode":       llx.StringData(string(d.TransferMode)),
		"nameServers":        llx.ArrayData(nameServers, types.String),
		"delegated":          llx.BoolDataPtr(d.delegated()),
		"whoisProtection":    llx.BoolDataPtr(d.whoisProtection()),
		"verificationStatus": llx.StringData(string(d.VerificationStatus)),
	})
	if err != nil {
		return nil, err
	}
	dom := res.(*mqlInwxDomain)
	dom.cacheRegistrant = intPtr(d.Registrant)
	dom.cacheAdmin = intPtr(d.Admin)
	dom.cacheTech = intPtr(d.Tech)
	dom.cacheBilling = intPtr(d.Billing)
	return dom, nil
}

func (r *mqlInwx) domains() ([]any, error) {
	list, err := listDomains(context.Background(), conn(r.MqlRuntime))
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for i := range list {
		d, err := newDomainResource(r.MqlRuntime, &list[i])
		if err != nil {
			return nil, err
		}
		res = append(res, d)
	}
	return res, nil
}

// initInwxDomain resolves a domain by name through the cached domain list,
// so `inwx.domain(name: "example.com")` costs no request beyond the listing.
// A name the account does not hold is a not-found error.
func initInwxDomain(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	var name string
	if a := args["name"]; a != nil {
		name, _ = a.Value.(string)
	}
	if name == "" {
		return nil, nil, errors.New("inwx.domain requires a name")
	}
	root, err := rootResource(runtime)
	if err != nil {
		return nil, nil, err
	}
	domains := root.GetDomains()
	if domains.Error != nil {
		return nil, nil, domains.Error
	}
	if d := findDomain(domains.Data, name); d != nil {
		return nil, d, nil
	}
	return nil, nil, fmt.Errorf("inwx.domain with name %q not found", name)
}

// findDomain returns the listed domain with the given name, matched on the
// Unicode or the ASCII-compatible form.
func findDomain(domains []any, name string) *mqlInwxDomain {
	want := normalizeDomain(name)
	for _, it := range domains {
		d, ok := it.(*mqlInwxDomain)
		if ok && (normalizeDomain(d.Name.Data) == want || (d.AceName.Data != "" && normalizeDomain(d.AceName.Data) == want)) {
			return d
		}
	}
	return nil
}

func (r *mqlInwxDomain) id() (string, error) {
	return "inwx.domain/" + normalizeDomain(r.Name.Data), nil
}

// inwxNameServerDomains are the domains of the INWX DNS hosts (ns.inwx.de,
// ns2.inwx.de, ns3.inwx.eu, ns4.inwx.com, ns5.inwx.net).
var inwxNameServerDomains = []string{"inwx.de", "inwx.eu", "inwx.com", "inwx.net"}

// isInwxNameServer reports whether a host is an INWX DNS server.
func isInwxNameServer(host string) bool {
	h := normalizeDomain(host)
	for _, d := range inwxNameServerDomains {
		if strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// usesInwxDNS is true when there is at least one name server and all of them
// are INWX DNS hosts.
func usesInwxDNS(nameServers []string) bool {
	if len(nameServers) == 0 {
		return false
	}
	for _, ns := range nameServers {
		if !isInwxNameServer(ns) {
			return false
		}
	}
	return true
}

func (r *mqlInwxDomain) usesInwxDns() (bool, error) {
	ns := make([]string, 0, len(r.NameServers.Data))
	for _, v := range r.NameServers.Data {
		if s, ok := v.(string); ok {
			ns = append(ns, s)
		}
	}
	return usesInwxDNS(ns), nil
}

func (r *mqlInwxDomain) registrant() (*mqlInwxContact, error) {
	c, err := contactByID(r.MqlRuntime, r.cacheRegistrant)
	if c == nil && err == nil {
		r.Registrant.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, err
}

func (r *mqlInwxDomain) admin() (*mqlInwxContact, error) {
	c, err := contactByID(r.MqlRuntime, r.cacheAdmin)
	if c == nil && err == nil {
		r.Admin.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, err
}

func (r *mqlInwxDomain) tech() (*mqlInwxContact, error) {
	c, err := contactByID(r.MqlRuntime, r.cacheTech)
	if c == nil && err == nil {
		r.Tech.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, err
}

func (r *mqlInwxDomain) billing() (*mqlInwxContact, error) {
	c, err := contactByID(r.MqlRuntime, r.cacheBilling)
	if c == nil && err == nil {
		r.Billing.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, err
}

// dnssecInfo is one entry of dnssec.info.
type dnssecInfo struct {
	Domain       connection.String `json:"domain"`
	KeyCount     connection.Int    `json:"keyCount"`
	DNSSecStatus connection.String `json:"dnssecStatus"`
}

type dnssecInfoResponse struct {
	Data []dnssecInfo `json:"data"`
}

// dnssecKeyRecord is one entry of dnssec.listkeys.
type dnssecKeyRecord struct {
	OwnerName    connection.String `json:"ownerName"`
	ID           connection.Int    `json:"id"`
	DomainID     connection.Int    `json:"domainId"`
	KeyTag       connection.Int    `json:"keyTag"`
	FlagID       connection.Int    `json:"flagId"`
	AlgorithmID  connection.Int    `json:"algorithmId"`
	PublicKey    connection.String `json:"publicKey"`
	DigestTypeID connection.Int    `json:"digestTypeId"`
	Digest       connection.String `json:"digest"`
	Created      connection.String `json:"created"`
	Status       connection.String `json:"status"`
	Active       connection.Bool   `json:"active"`
}

type dnssecKeysResponse struct {
	DNSKey json.RawMessage `json:"dnskey"`
}

// getDNSSECInfo reads the DNSSEC status of every domain in one call, keyed
// by normalized domain name.
func getDNSSECInfo(ctx context.Context, c caller) (map[string]dnssecInfo, error) {
	var res dnssecInfoResponse
	if err := c.Call(ctx, "dnssec.info", nil, &res); err != nil {
		return nil, err
	}
	out := make(map[string]dnssecInfo, len(res.Data))
	for _, d := range res.Data {
		out[normalizeDomain(string(d.Domain))] = d
	}
	return out, nil
}

// listDNSSECKeys reads every manually managed DNSSEC key of the account in
// one call (pagelimit 0 is no limit).
func listDNSSECKeys(ctx context.Context, c caller) ([]dnssecKeyRecord, error) {
	var res dnssecKeysResponse
	if err := c.Call(ctx, "dnssec.listkeys", map[string]any{"pagelimit": 0}, &res); err != nil {
		return nil, err
	}
	if isEmptyJSON(res.DNSKey) {
		return nil, nil
	}
	var keys []dnssecKeyRecord
	if err := json.Unmarshal(res.DNSKey, &keys); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("inwx dnssec.listkeys response does not parse: %w", err))
	}
	return keys, nil
}

// fetchDNSSEC reads the DNSSEC status and keys of all domains once per
// connection. Both calls cover the whole account, so a scan costs two
// requests, not two per domain.
// dnssecCache holds the account's dnssec.info table and dnssec.listkeys
// list. Each is read once per scan and independently, so a failure of one
// leaves the other readable. A failure is kept for the scan: the connection
// already retries server errors and rate limits, and repeating a failed
// account-wide call once per domain would multiply it.
type dnssecCache struct {
	infoOnce sync.Once
	info     map[string]dnssecInfo
	infoErr  error

	keysOnce sync.Once
	keys     []dnssecKeyRecord
	keysErr  error
}

func (d *dnssecCache) getInfo(ctx context.Context, c caller) (map[string]dnssecInfo, error) {
	d.infoOnce.Do(func() { d.info, d.infoErr = getDNSSECInfo(ctx, c) })
	return d.info, d.infoErr
}

func (d *dnssecCache) getKeys(ctx context.Context, c caller) ([]dnssecKeyRecord, error) {
	d.keysOnce.Do(func() { d.keys, d.keysErr = listDNSSECKeys(ctx, c) })
	return d.keys, d.keysErr
}

func (r *mqlInwxDomain) dnssecInfo() (*dnssecInfo, error) {
	root, err := rootResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	info, err := root.dnssec.getInfo(context.Background(), conn(r.MqlRuntime))
	if err != nil {
		return nil, err
	}
	if d, ok := info[normalizeDomain(r.Name.Data)]; ok {
		return &d, nil
	}
	if r.AceName.Data != "" {
		if d, ok := info[normalizeDomain(r.AceName.Data)]; ok {
			return &d, nil
		}
	}
	return nil, nil
}

func (r *mqlInwxDomain) dnssecStatus() (string, error) {
	info, err := r.dnssecInfo()
	if err != nil {
		return "", err
	}
	if info == nil || info.DNSSecStatus == "" {
		r.DnssecStatus.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(info.DNSSecStatus), nil
}

// dnssecKeyCount is 0 for a domain dnssec.info does not list: INWX holds no
// key for it.
func (r *mqlInwxDomain) dnssecKeyCount() (int64, error) {
	info, err := r.dnssecInfo()
	if err != nil || info == nil {
		return 0, err
	}
	return int64(info.KeyCount), nil
}

func (r *mqlInwxDomain) dnssecEnabled() (bool, error) {
	n, err := r.dnssecKeyCount()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// keysForDomain returns the keys owned by the domain, matched on the domain
// id or the owner name.
func keysForDomain(keys []dnssecKeyRecord, domainID int64, names ...string) []dnssecKeyRecord {
	var out []dnssecKeyRecord
	for _, k := range keys {
		match := domainID != 0 && int64(k.DomainID) == domainID
		owner := normalizeDomain(string(k.OwnerName))
		for _, n := range names {
			if n != "" && owner == normalizeDomain(n) {
				match = true
			}
		}
		if match {
			out = append(out, k)
		}
	}
	return out
}

func (r *mqlInwxDomain) dnssecKeys() ([]any, error) {
	root, err := rootResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	keys, err := root.dnssec.getKeys(context.Background(), conn(r.MqlRuntime))
	if err != nil {
		return nil, err
	}
	mine := keysForDomain(keys, r.Id.Data, r.Name.Data, r.AceName.Data)
	res := make([]any, 0, len(mine))
	for _, k := range mine {
		obj, err := CreateResource(r.MqlRuntime, "inwx.dnssecKey", map[string]*llx.RawData{
			"__id":       llx.StringData("inwx.dnssecKey/" + strconv.FormatInt(int64(k.ID), 10)),
			"id":         llx.IntData(int64(k.ID)),
			"keyTag":     llx.IntData(int64(k.KeyTag)),
			"flags":      llx.IntData(int64(k.FlagID)),
			"algorithm":  llx.IntData(int64(k.AlgorithmID)),
			"digestType": llx.IntData(int64(k.DigestTypeID)),
			"digest":     llx.StringData(string(k.Digest)),
			"publicKey":  llx.StringData(string(k.PublicKey)),
			"status":     llx.StringData(string(k.Status)),
			"active":     llx.BoolDataPtr(k.Active.Ptr()),
			"createdAt":  llx.TimeDataPtr(connection.ParseTime(string(k.Created))),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (r *mqlInwxDomain) zone() (*mqlInwxDnsZone, error) {
	root, err := rootResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	zones := root.GetDnsZones()
	if zones.Error != nil {
		return nil, zones.Error
	}
	if z := findZone(zones.Data, r.Name.Data, r.AceName.Data); z != nil {
		return z, nil
	}
	r.Zone.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
