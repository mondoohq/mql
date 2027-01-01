// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/namecheap/connection"
)

// domainEntry is one <Domain> of namecheap.domains.getList.
type domainEntry struct {
	ID         string `xml:"ID,attr"`
	Name       string `xml:"Name,attr"`
	User       string `xml:"User,attr"`
	Created    string `xml:"Created,attr"`
	Expires    string `xml:"Expires,attr"`
	IsExpired  string `xml:"IsExpired,attr"`
	IsLocked   string `xml:"IsLocked,attr"`
	AutoRenew  string `xml:"AutoRenew,attr"`
	WhoisGuard string `xml:"WhoisGuard,attr"`
	IsPremium  string `xml:"IsPremium,attr"`
	IsOurDNS   string `xml:"IsOurDNS,attr"`
}

type domainListResponse struct {
	Domains []domainEntry `xml:"DomainGetListResult>Domain"`
	Paging  paging        `xml:"Paging"`
}

// listDomains walks namecheap.domains.getList over all pages.
func listDomains(ctx context.Context, conn *connection.NamecheapConnection) ([]domainEntry, error) {
	return walkPages("domain", func(page int) ([]domainEntry, paging, error) {
		res, err := connection.Call[domainListResponse](ctx, conn, "namecheap.domains.getList", url.Values{
			"ListType": {"ALL"},
			"Page":     {strconv.Itoa(page)},
			"PageSize": {strconv.Itoa(pageSize)},
			"SortBy":   {"NAME"},
		})
		if err != nil {
			return nil, paging{}, err
		}
		return res.Domains, res.Paging, nil
	})
}

func (r *mqlNamecheap) domains() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.NamecheapConnection)
	list, err := listDomains(context.Background(), conn)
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

// normalizeDomain lowercases a domain name and drops a trailing dot.
func normalizeDomain(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func domainResourceID(name string) string {
	return "namecheap.domain/" + normalizeDomain(name)
}

// isPrivacyEnabled reports whether a WhoisGuard status of the domain list
// means privacy is on. DISABLED, NOTPRESENT, and an absent value are off.
func isPrivacyEnabled(status string) bool {
	return strings.EqualFold(strings.TrimSpace(status), "ENABLED")
}

func newDomainResource(runtime *plugin.Runtime, d *domainEntry) (*mqlNamecheapDomain, error) {
	privacy := strings.TrimSpace(d.WhoisGuard)
	res, err := CreateResource(runtime, "namecheap.domain", map[string]*llx.RawData{
		"__id":             llx.StringData(domainResourceID(d.Name)),
		"name":             llx.StringData(d.Name),
		"id":               intData(d.ID),
		"owner":            llx.StringData(d.User),
		"createdAt":        llx.TimeDataPtr(parseDate(d.Created)),
		"expiresAt":        llx.TimeDataPtr(parseDate(d.Expires)),
		"expired":          llx.BoolDataPtr(parseBool(d.IsExpired)),
		"locked":           llx.BoolDataPtr(parseBool(d.IsLocked)),
		"autoRenewEnabled": llx.BoolDataPtr(parseBool(d.AutoRenew)),
		"privacyStatus":    llx.StringData(privacy),
		"privacyEnabled":   llx.BoolData(isPrivacyEnabled(privacy)),
		"premium":          llx.BoolDataPtr(parseBool(d.IsPremium)),
		"usesNamecheapDns": llx.BoolDataPtr(parseBool(d.IsOurDNS)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlNamecheapDomain), nil
}

// initNamecheapDomain resolves a domain by name through the cached domain
// list, so `namecheap.domain(name: "example.com")` costs no request beyond
// the listing. A name the account does not hold is a not-found error.
func initNamecheapDomain(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	var name string
	if a := args["name"]; a != nil {
		name, _ = a.Value.(string)
	}
	if name == "" {
		return nil, nil, errors.New("namecheap.domain requires a name")
	}
	d, err := lookupDomain(runtime, name)
	if err != nil {
		return nil, nil, err
	}
	if d == nil {
		return nil, nil, fmt.Errorf("namecheap.domain with name %q not found", name)
	}
	return nil, d, nil
}

// lookupDomain returns the account's domain with the given name from the
// cached domain list, or nil when the account does not hold it.
func lookupDomain(runtime *plugin.Runtime, name string) (*mqlNamecheapDomain, error) {
	obj, err := CreateResource(runtime, "namecheap", nil)
	if err != nil {
		return nil, err
	}
	domains := obj.(*mqlNamecheap).GetDomains()
	if domains.Error != nil {
		return nil, domains.Error
	}
	return findDomain(domains.Data, name), nil
}

// findDomain returns the listed domain with the given name. Domain names are
// case-insensitive and may be written with a trailing dot.
func findDomain(domains []any, name string) *mqlNamecheapDomain {
	want := normalizeDomain(name)
	for _, it := range domains {
		d, ok := it.(*mqlNamecheapDomain)
		if ok && normalizeDomain(d.Name.Data) == want {
			return d
		}
	}
	return nil
}

func (r *mqlNamecheapDomain) id() (string, error) {
	return domainResourceID(r.Name.Data), nil
}

// splitDomain splits a registered domain into the SLD and TLD the DNS
// commands take: "example.co.uk" is SLD "example" and TLD "co.uk".
func splitDomain(name string) (string, string, error) {
	n := normalizeDomain(name)
	sld, tld, ok := strings.Cut(n, ".")
	if !ok || sld == "" || tld == "" {
		return "", "", fmt.Errorf("namecheap: %q is not a registered domain name", name)
	}
	return sld, tld, nil
}

// domainInfo is the part of namecheap.domains.getInfo this provider reads.
// Contacts, the WhoisGuard forwarding address, and modification rights are
// not decoded.
type domainInfo struct {
	Status     string `xml:"Status,attr"`
	Whoisguard struct {
		Enabled     string `xml:"Enabled,attr"`
		ExpiredDate string `xml:"ExpiredDate"`
	} `xml:"Whoisguard"`
	PremiumDNS struct {
		IsActive string `xml:"IsActive"`
	} `xml:"PremiumDnsSubscription"`
	DNS struct {
		ProviderType string `xml:"ProviderType,attr"`
	} `xml:"DnsDetails"`
}

type domainInfoResponse struct {
	Result domainInfo `xml:"DomainGetInfoResult"`
}

// hostEntry is one <host> of namecheap.domains.dns.getHosts.
type hostEntry struct {
	HostID   string `xml:"HostId,attr"`
	Name     string `xml:"Name,attr"`
	Type     string `xml:"Type,attr"`
	Address  string `xml:"Address,attr"`
	MXPref   string `xml:"MXPref,attr"`
	TTL      string `xml:"TTL,attr"`
	IsActive string `xml:"IsActive,attr"`
}

type hostsResult struct {
	EmailType string      `xml:"EmailType,attr"`
	Hosts     []hostEntry `xml:"host"`
}

type hostsResponse struct {
	Result hostsResult `xml:"DomainDNSGetHostsResult"`
}

type mqlNamecheapDomainInternal struct {
	info  cached[domainInfo]
	hosts cached[hostsResult]
}

func (r *mqlNamecheapDomain) conn() *connection.NamecheapConnection {
	return r.MqlRuntime.Connection.(*connection.NamecheapConnection)
}

func (r *mqlNamecheapDomain) fetchInfo() (*domainInfo, error) {
	return r.info.get(func() (*domainInfo, error) {
		res, err := connection.Call[domainInfoResponse](context.Background(), r.conn(), "namecheap.domains.getInfo", url.Values{
			"DomainName": {r.Name.Data},
		})
		if err != nil {
			return nil, err
		}
		return &res.Result, nil
	})
}

func getHosts(ctx context.Context, conn *connection.NamecheapConnection, domain string) (*hostsResult, error) {
	sld, tld, err := splitDomain(domain)
	if err != nil {
		return nil, err
	}
	res, err := connection.Call[hostsResponse](ctx, conn, "namecheap.domains.dns.getHosts", url.Values{
		"SLD": {sld},
		"TLD": {tld},
	})
	if err != nil {
		return nil, err
	}
	return &res.Result, nil
}

func (r *mqlNamecheapDomain) fetchHosts() (*hostsResult, error) {
	return r.hosts.get(func() (*hostsResult, error) {
		return getHosts(context.Background(), r.conn(), r.Name.Data)
	})
}

type registrarLockResponse struct {
	Result struct {
		Status string `xml:"RegistrarLockStatus,attr"`
	} `xml:"DomainGetRegistrarLockResult"`
}

func getRegistrarLock(ctx context.Context, conn *connection.NamecheapConnection, domain string) (bool, error) {
	res, err := connection.Call[registrarLockResponse](ctx, conn, "namecheap.domains.getRegistrarLock", url.Values{
		"DomainName": {domain},
	})
	if err != nil {
		return false, err
	}
	b := parseBool(res.Result.Status)
	if b == nil {
		return false, llx.MalformedData(fmt.Errorf("namecheap: registrar lock status of %s is %q, not a boolean", domain, res.Result.Status))
	}
	return *b, nil
}

func (r *mqlNamecheapDomain) registrarLockEnabled() (bool, error) {
	return getRegistrarLock(context.Background(), r.conn(), r.Name.Data)
}

type dnsListResponse struct {
	Nameservers []string `xml:"DomainDNSGetListResult>Nameserver"`
}

func getNameServers(ctx context.Context, conn *connection.NamecheapConnection, domain string) ([]string, error) {
	sld, tld, err := splitDomain(domain)
	if err != nil {
		return nil, err
	}
	res, err := connection.Call[dnsListResponse](ctx, conn, "namecheap.domains.dns.getList", url.Values{
		"SLD": {sld},
		"TLD": {tld},
	})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(res.Nameservers))
	for _, ns := range res.Nameservers {
		if ns = strings.TrimSpace(ns); ns != "" {
			out = append(out, ns)
		}
	}
	return out, nil
}

func (r *mqlNamecheapDomain) nameServers() ([]any, error) {
	list, err := getNameServers(context.Background(), r.conn(), r.Name.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, ns := range list {
		res = append(res, ns)
	}
	return res, nil
}

func (r *mqlNamecheapDomain) status() (string, error) {
	info, err := r.fetchInfo()
	if err != nil {
		return "", err
	}
	if info.Status == "" {
		r.Status.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return info.Status, nil
}

func (r *mqlNamecheapDomain) dnsProviderType() (string, error) {
	info, err := r.fetchInfo()
	if err != nil {
		return "", err
	}
	if info.DNS.ProviderType == "" {
		r.DnsProviderType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return info.DNS.ProviderType, nil
}

func (r *mqlNamecheapDomain) premiumDnsEnabled() (bool, error) {
	info, err := r.fetchInfo()
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(info.PremiumDNS.IsActive) == "" {
		r.PremiumDnsEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	b := parseBool(info.PremiumDNS.IsActive)
	if b == nil {
		return false, llx.MalformedData(fmt.Errorf("namecheap reports %q as the PremiumDNS status of %s", info.PremiumDNS.IsActive, r.Name.Data))
	}
	return *b, nil
}

func (r *mqlNamecheapDomain) privacyExpiresAt() (*time.Time, error) {
	info, err := r.fetchInfo()
	if err != nil {
		return nil, err
	}
	t := parseDate(info.Whoisguard.ExpiredDate)
	if t == nil {
		r.PrivacyExpiresAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (r *mqlNamecheapDomain) emailType() (string, error) {
	h, err := r.fetchHosts()
	if err != nil {
		return "", err
	}
	if h.EmailType == "" {
		r.EmailType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return h.EmailType, nil
}

// recordID identifies a host record within its domain. Namecheap gives every
// record a HostId; a record without one falls back to its content.
func recordID(domain string, h hostEntry) string {
	if id := strings.TrimSpace(h.HostID); id != "" {
		return "namecheap.domain.record/" + normalizeDomain(domain) + "/" + id
	}
	return strings.Join([]string{"namecheap.domain.record", normalizeDomain(domain), h.Type, h.Name, h.Address, h.MXPref}, "/")
}

// mxPrefData reports the MX preference of an MX record and null for any
// other type: the API returns an MXPref of 10 on every record.
func mxPrefData(h hostEntry) *llx.RawData {
	if !strings.EqualFold(strings.TrimSpace(h.Type), "MX") {
		return llx.NilData
	}
	return intData(h.MXPref)
}

func (r *mqlNamecheapDomain) records() ([]any, error) {
	h, err := r.fetchHosts()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(h.Hosts))
	for _, host := range h.Hosts {
		obj, err := CreateResource(r.MqlRuntime, "namecheap.domain.record", map[string]*llx.RawData{
			"__id":    llx.StringData(recordID(r.Name.Data, host)),
			"id":      intData(host.HostID),
			"name":    llx.StringData(host.Name),
			"type":    llx.StringData(host.Type),
			"address": llx.StringData(host.Address),
			"ttl":     intData(host.TTL),
			"mxPref":  mxPrefData(host),
			"active":  llx.BoolDataPtr(parseBool(host.IsActive)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// emailForward is one <Forward mailbox="..."> of
// namecheap.domains.dns.getEmailForwarding. The mailboxid attribute changes
// on every update, so it is not read.
type emailForward struct {
	Mailbox   string `xml:"mailbox,attr"`
	ForwardTo string `xml:",chardata"`
}

type emailForwardingResponse struct {
	Forwards []emailForward `xml:"DomainDNSGetEmailForwardingResult>Forward"`
}

func getEmailForwards(ctx context.Context, conn *connection.NamecheapConnection, domain string) ([]emailForward, error) {
	res, err := connection.Call[emailForwardingResponse](ctx, conn, "namecheap.domains.dns.getEmailForwarding", url.Values{
		"DomainName": {domain},
	})
	if err != nil {
		return nil, err
	}
	out := make([]emailForward, 0, len(res.Forwards))
	for _, f := range res.Forwards {
		f.Mailbox = strings.TrimSpace(f.Mailbox)
		f.ForwardTo = strings.TrimSpace(f.ForwardTo)
		out = append(out, f)
	}
	return out, nil
}

func (r *mqlNamecheapDomain) emailForwards() ([]any, error) {
	list, err := getEmailForwards(context.Background(), r.conn(), r.Name.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, f := range list {
		obj, err := CreateResource(r.MqlRuntime, "namecheap.domain.emailForward", map[string]*llx.RawData{
			"__id":      llx.StringData("namecheap.domain.emailForward/" + normalizeDomain(r.Name.Data) + "/" + f.Mailbox + "/" + f.ForwardTo),
			"mailbox":   llx.StringData(f.Mailbox),
			"forwardTo": llx.StringData(f.ForwardTo),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}
