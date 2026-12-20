// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package rdap reads domain registration data over the Registration Data
// Access Protocol (RFC 9083 responses, RFC 9224 bootstrap).
//
// The server for a domain is found through IANA's RDAP bootstrap registry,
// keyed by TLD. Only registration facts are decoded: registrar, events,
// status, nameservers, DNSSEC delegation and a registrant organization when
// one is published. Contact data of people (names, addresses, phone numbers,
// email addresses) is never decoded.
package rdap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// DefaultBootstrapURL is IANA's RDAP bootstrap registry for domain names.
const DefaultBootstrapURL = "https://data.iana.org/rdap/dns.json"

const (
	// maxResponseBytes caps a single RDAP or bootstrap response. A domain
	// object is a few kilobytes; the bootstrap file is under 100 KB.
	maxResponseBytes = 4 << 20
	// bootstrapTTL is how long a fetched bootstrap file is reused. IANA
	// updates it a few times a month.
	bootstrapTTL = 24 * time.Hour
	userAgent    = "mql-network-provider"
)

// ErrNoService means the bootstrap registry lists no RDAP server for the TLD.
var ErrNoService = errors.New("no RDAP service is registered for this TLD")

// ErrNotFound means the RDAP server answered 404 for the domain: the registry
// holds no registration for it.
var ErrNotFound = errors.New("domain is not registered")

// HTTPError is a non-success HTTP answer from an RDAP or bootstrap server.
type HTTPError struct {
	URL        string
	StatusCode int
	// RetryAfter is the server's Retry-After hint, zero when it sent none.
	RetryAfter time.Duration
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("RDAP request to %s failed with HTTP status %d", e.URL, e.StatusCode)
}

// MalformedError means a server's answer did not decode as the expected JSON.
type MalformedError struct {
	URL string
	Err error
}

func (e *MalformedError) Error() string {
	return "cannot decode the RDAP response from " + e.URL + ": " + e.Err.Error()
}

func (e *MalformedError) Unwrap() error { return e.Err }

// Client looks up domain registrations. The zero value is not usable; use
// NewClient.
type Client struct {
	HTTP         *http.Client
	BootstrapURL string

	mu            sync.Mutex
	bootstrap     *bootstrap
	bootstrapTime time.Time
}

// NewClient returns a client that uses IANA's bootstrap registry.
func NewClient() *Client {
	return &Client{
		HTTP:         &http.Client{Timeout: 30 * time.Second},
		BootstrapURL: DefaultBootstrapURL,
	}
}

var (
	defaultClientOnce sync.Once
	defaultClient     *Client
)

// DefaultClient is shared across lookups so the bootstrap file is fetched once
// per process rather than once per domain.
func DefaultClient() *Client {
	defaultClientOnce.Do(func() { defaultClient = NewClient() })
	return defaultClient
}

// Registration is the decoded registration data of one domain.
type Registration struct {
	// LDHName is the domain name in letters-digits-hyphen form, lower case.
	LDHName string
	Handle  string
	// Status holds the RDAP status values as the server published them
	// (RFC 9083 section 10.2.2), for example "client transfer prohibited".
	Status        []string
	RegistrarName string
	// RegistrarIANAID is nil when the registrar entity carries no IANA
	// Registrar ID.
	RegistrarIANAID *int64
	RegisteredAt    *time.Time
	ExpiresAt       *time.Time
	LastChangedAt   *time.Time
	// Nameservers are lower-case host names, in the server's order.
	Nameservers []string
	// DelegationSigned is nil when the response has no secureDNS member.
	DelegationSigned *bool
	// HasRegistrant reports whether the response carries a registrant entity
	// at all, redacted or not.
	HasRegistrant bool
	// RegistrantOrganization is the vCard org of the registrant entity, empty
	// when absent or redacted.
	RegistrantOrganization string
	// RelatedURL is the registrar's own RDAP record for the domain, when the
	// registry links one (rel "related", type application/rdap+json). Thin
	// registries such as .com publish registrant data only there.
	RelatedURL string
	// Server is the URL that answered.
	Server string
}

// TransferLocked reports whether the registration carries a transfer
// prohibition set by either the registrar or the registry.
func (r *Registration) TransferLocked() bool {
	for _, s := range EPPStatus(r.Status) {
		if s == "clientTransferProhibited" || s == "serverTransferProhibited" {
			return true
		}
	}
	return false
}

// RegistrableDomain returns the name a registry holds the registration for:
// the ICANN public suffix plus one label. Private suffixes from the public
// suffix list (github.io, for example) are skipped, since their registrations
// live at the ICANN registry one level up. A host whose TLD is not on the
// list is treated as having a one-label suffix.
func RegistrableDomain(host string) (string, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return "", errors.New("empty domain name")
	}
	if net.ParseIP(host) != nil {
		return "", errors.New(host + " is an IP address, not a domain name")
	}
	labels := strings.Split(host, ".")
	suffixLabels := 1
	for i := len(labels) - 1; i >= 0; i-- {
		candidate := strings.Join(labels[i:], ".")
		ps, icann := publicsuffix.PublicSuffix(candidate)
		if icann && ps == candidate {
			suffixLabels = len(labels) - i
		}
	}
	if suffixLabels >= len(labels) {
		return "", errors.New(host + " is a public suffix, not a registrable domain")
	}
	return strings.Join(labels[len(labels)-suffixLabels-1:], "."), nil
}

// Lookup reads the registration of domain, which must already be a
// registrable domain (see RegistrableDomain).
func (c *Client) Lookup(ctx context.Context, domain string) (*Registration, error) {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	b, err := c.loadBootstrap(ctx)
	if err != nil {
		return nil, err
	}
	base := b.serverFor(domain)
	if base == "" {
		return nil, ErrNoService
	}
	return c.fetch(ctx, base+"domain/"+domain)
}

// LookupURL reads a domain object from a full RDAP URL, such as the
// registrar record a registry links as related.
func (c *Client) LookupURL(ctx context.Context, url string) (*Registration, error) {
	return c.fetch(ctx, url)
}

func (c *Client) fetch(ctx context.Context, url string) (*Registration, error) {
	var resp domainResponse
	status, err := c.getJSON(ctx, url, &resp)
	if status == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	reg := resp.registration()
	reg.Server = url
	return reg, nil
}

func (c *Client) getJSON(ctx context.Context, url string, v any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", userAgent)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxResponseBytes))
		return res.StatusCode, &HTTPError{URL: url, StatusCode: res.StatusCode, RetryAfter: parseRetryAfter(res.Header.Get("Retry-After"), time.Now())}
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return res.StatusCode, err
	}
	if len(body) > maxResponseBytes {
		return res.StatusCode, &MalformedError{URL: url, Err: errors.New("response exceeds " + strconv.Itoa(maxResponseBytes) + " bytes")}
	}
	if err := json.Unmarshal(body, v); err != nil {
		return res.StatusCode, &MalformedError{URL: url, Err: err}
	}
	return res.StatusCode, nil
}

// parseRetryAfter reads a Retry-After header in either of its two forms,
// delay-seconds or an HTTP date.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// bootstrap is the RFC 9224 bootstrap file, indexed by lower-case TLD label
// sequence.
type bootstrap struct {
	servers map[string]string
}

type bootstrapFile struct {
	Services [][][]string `json:"services"`
}

func (c *Client) loadBootstrap(ctx context.Context) (*bootstrap, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bootstrap != nil && time.Since(c.bootstrapTime) < bootstrapTTL {
		return c.bootstrap, nil
	}
	var f bootstrapFile
	if _, err := c.getJSON(ctx, c.BootstrapURL, &f); err != nil {
		return nil, err
	}
	b, err := parseBootstrap(f)
	if err != nil {
		return nil, &MalformedError{URL: c.BootstrapURL, Err: err}
	}
	c.bootstrap = b
	c.bootstrapTime = time.Now()
	return b, nil
}

func parseBootstrap(f bootstrapFile) (*bootstrap, error) {
	b := &bootstrap{servers: map[string]string{}}
	for _, svc := range f.Services {
		if len(svc) < 2 {
			return nil, errors.New("bootstrap service entry has fewer than two members")
		}
		base := pickServer(svc[1])
		if base == "" {
			continue
		}
		for _, entry := range svc[0] {
			b.servers[strings.ToLower(strings.TrimSuffix(entry, "."))] = base
		}
	}
	if len(b.servers) == 0 {
		return nil, errors.New("bootstrap file lists no services")
	}
	return b, nil
}

// pickServer prefers an HTTPS base URL, as RFC 9224 section 3 recommends, and
// makes sure it ends with a slash.
func pickServer(urls []string) string {
	chosen := ""
	for _, u := range urls {
		if strings.HasPrefix(strings.ToLower(u), "https://") {
			chosen = u
			break
		}
		if chosen == "" {
			chosen = u
		}
	}
	if chosen != "" && !strings.HasSuffix(chosen, "/") {
		chosen += "/"
	}
	return chosen
}

// serverFor finds the longest bootstrap entry that is a label-wise suffix of
// domain (RFC 9224 section 4).
func (b *bootstrap) serverFor(domain string) string {
	labels := strings.Split(domain, ".")
	for i := 1; i < len(labels); i++ {
		if s, ok := b.servers[strings.Join(labels[i:], ".")]; ok {
			return s
		}
	}
	return ""
}

// RFC 9083 response members, limited to what is decoded.

type domainResponse struct {
	ObjectClassName string       `json:"objectClassName"`
	Handle          string       `json:"handle"`
	LDHName         string       `json:"ldhName"`
	Status          []string     `json:"status"`
	Events          []event      `json:"events"`
	Entities        []entity     `json:"entities"`
	Nameservers     []nameserver `json:"nameservers"`
	SecureDNS       *secureDNS   `json:"secureDNS"`
	Links           []link       `json:"links"`
}

type event struct {
	EventAction string `json:"eventAction"`
	EventDate   string `json:"eventDate"`
}

type entity struct {
	Roles      []string        `json:"roles"`
	PublicIDs  []publicID      `json:"publicIds"`
	VCardArray json.RawMessage `json:"vcardArray"`
	Entities   []entity        `json:"entities"`
}

type publicID struct {
	Type       string `json:"type"`
	Identifier string `json:"identifier"`
}

type nameserver struct {
	LDHName string `json:"ldhName"`
}

type secureDNS struct {
	DelegationSigned *bool `json:"delegationSigned"`
}

type link struct {
	Rel  string `json:"rel"`
	Href string `json:"href"`
	Type string `json:"type"`
}

func (d *domainResponse) registration() *Registration {
	r := &Registration{
		LDHName: strings.TrimSuffix(strings.ToLower(d.LDHName), "."),
		Handle:  d.Handle,
		Status:  d.Status,
	}
	for _, e := range d.Events {
		t := parseEventDate(e.EventDate)
		if t == nil {
			continue
		}
		switch strings.ToLower(e.EventAction) {
		case "registration":
			r.RegisteredAt = t
		case "expiration":
			r.ExpiresAt = t
		case "last changed":
			r.LastChangedAt = t
		}
	}
	for i := range d.Entities {
		e := &d.Entities[i]
		if hasRole(e.Roles, "registrar") && r.RegistrarName == "" {
			card := parseVCard(e.VCardArray)
			r.RegistrarName = card.fn
			if r.RegistrarName == "" {
				r.RegistrarName = card.org
			}
			for _, id := range e.PublicIDs {
				if strings.EqualFold(id.Type, "IANA Registrar ID") {
					if n, err := strconv.ParseInt(strings.TrimSpace(id.Identifier), 10, 64); err == nil {
						r.RegistrarIANAID = &n
					}
				}
			}
		}
		if hasRole(e.Roles, "registrant") {
			r.HasRegistrant = true
			if org := publicOrganization(parseVCard(e.VCardArray).org); org != "" && r.RegistrantOrganization == "" {
				r.RegistrantOrganization = org
			}
		}
	}
	for _, ns := range d.Nameservers {
		if name := strings.TrimSuffix(strings.ToLower(ns.LDHName), "."); name != "" {
			r.Nameservers = append(r.Nameservers, name)
		}
	}
	if d.SecureDNS != nil {
		r.DelegationSigned = d.SecureDNS.DelegationSigned
	}
	for _, l := range d.Links {
		if strings.EqualFold(l.Rel, "related") && strings.Contains(strings.ToLower(l.Type), "rdap+json") && l.Href != "" {
			r.RelatedURL = l.Href
			break
		}
	}
	return r
}

func hasRole(roles []string, role string) bool {
	for _, r := range roles {
		if strings.EqualFold(r, role) {
			return true
		}
	}
	return false
}

func parseEventDate(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// vcard holds the two vCard properties read from an entity: the formatted
// name and the organization. Nothing else is decoded.
type vcard struct {
	fn  string
	org string
}

// parseVCard reads a jCard (RFC 7095): ["vcard", [[name, params, type,
// value...], ...]]. A malformed card yields an empty result.
func parseVCard(raw json.RawMessage) vcard {
	var out vcard
	if len(raw) == 0 {
		return out
	}
	var top []json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || len(top) < 2 {
		return out
	}
	var props [][]json.RawMessage
	if err := json.Unmarshal(top[1], &props); err != nil {
		return out
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var name string
		if err := json.Unmarshal(p[0], &name); err != nil {
			continue
		}
		switch strings.ToLower(name) {
		case "fn":
			if out.fn == "" {
				out.fn = firstText(p[3])
			}
		case "org":
			if out.org == "" {
				out.org = firstText(p[3])
			}
		}
	}
	return out
}

// firstText reads a jCard value that is either a string or a structured
// value (an array whose first member is the main component).
func firstText(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		return firstText(arr[0])
	}
	return ""
}

// publicOrganization drops placeholders registries publish in place of a
// redacted organization.
func publicOrganization(org string) string {
	org = strings.TrimSpace(org)
	lower := strings.ToLower(org)
	if org == "" || strings.Contains(lower, "redacted") || strings.Contains(lower, "not disclosed") {
		return ""
	}
	return org
}

// eppStatusByRDAP maps RDAP domain status values to EPP status codes, per RFC 8056
// section 2. RDAP values without an EPP counterpart (locked, obscured,
// validated, ...) have no entry.
var eppStatusByRDAP = map[string]string{
	"add period":                 "addPeriod",
	"auto renew period":          "autoRenewPeriod",
	"client delete prohibited":   "clientDeleteProhibited",
	"client hold":                "clientHold",
	"client renew prohibited":    "clientRenewProhibited",
	"client transfer prohibited": "clientTransferProhibited",
	"client update prohibited":   "clientUpdateProhibited",
	"inactive":                   "inactive",
	"active":                     "ok",
	"pending create":             "pendingCreate",
	"pending delete":             "pendingDelete",
	"pending renew":              "pendingRenew",
	"pending restore":            "pendingRestore",
	"pending transfer":           "pendingTransfer",
	"pending update":             "pendingUpdate",
	"redemption period":          "redemptionPeriod",
	"renew period":               "renewPeriod",
	"server delete prohibited":   "serverDeleteProhibited",
	"server hold":                "serverHold",
	"server renew prohibited":    "serverRenewProhibited",
	"server transfer prohibited": "serverTransferProhibited",
	"server update prohibited":   "serverUpdateProhibited",
	"transfer period":            "transferPeriod",
}

// EPPStatus converts RDAP status values to EPP status codes. Values with no
// EPP counterpart are dropped; duplicates are kept once.
func EPPStatus(status []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range status {
		code, ok := eppStatusByRDAP[strings.ToLower(strings.Join(strings.Fields(s), " "))]
		if !ok || seen[code] {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	return out
}
