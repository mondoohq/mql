// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/go-ldap/ldap/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ldap/connection"
	"go.mondoo.com/mql/types"
)

func ldapConn(runtime *plugin.Runtime) *connection.LdapConnection {
	return runtime.Connection.(*connection.LdapConnection)
}

// directory returns the cached root resource.
func directory(runtime *plugin.Runtime) (*mqlLdap, error) {
	r, err := NewResource(runtime, "ldap", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return r.(*mqlLdap), nil
}

type mqlLdapInternal struct {
	indexLock sync.Mutex
	index     *directoryIndex
	// lookupLock guards the DN maps and the organizational unit buckets,
	// each built once from a cached list.
	lookupLock  sync.Mutex
	usersByDN   map[string]*mqlLdapUser
	groupsByDN  map[string]*mqlLdapGroup
	ousByDN     map[string]*mqlLdapOrganizationalUnit
	usersBelow  map[string][]*mqlLdapUser
	groupsBelow map[string][]*mqlLdapGroup
	// policyDefaultErr says why passwordPolicies could not tell the default
	// policy.
	policyDefaultErr error
	// policyRefused says why a naming context could not be searched for
	// policies.
	policyRefused error
	// policyDefaults is the default policy DN per OpenLDAP database suffix.
	policyDefaults map[string]string
	policyLock     sync.Mutex
	policies       *policyIndex
}

func (r *mqlLdap) id() (string, error) {
	return "ldap", nil
}

func (r *mqlLdap) baseDn() (string, error) {
	return ldapConn(r.MqlRuntime).BaseDN(), nil
}

func (r *mqlLdap) authzId() (string, error) {
	id, err := ldapConn(r.MqlRuntime).AuthzID()
	if err != nil {
		return "", err
	}
	if id == nil {
		r.AuthzId.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *id, nil
}

func (r *mqlLdap) product() string {
	return detectProduct(ldapConn(r.MqlRuntime).RootDSE())
}

// ldap.server

type mqlLdapServerInternal struct {
	probeOnce sync.Once
	probe     *connection.ProbeResult
	probeErr  error
}

func initLdapServer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	conn := ldapConn(runtime)
	root := conn.RootDSE()

	tlsVersion, cipherSuite := "", ""
	if state, ok := conn.TLSState(); ok {
		tlsVersion = tls.VersionName(state.Version)
		cipherSuite = tls.CipherSuiteName(state.CipherSuite)
	}

	versions := []any{}
	for _, v := range attrs(root, "supportedLDAPVersion") {
		if n := parseIntPtr(v); n != nil {
			versions = append(versions, *n)
		}
	}

	vendorVersion := attr(root, "vendorVersion")
	product := detectProduct(root)
	if vendorVersion == "" && product == ProductOpenLDAP {
		vendorVersion = openLDAPVersion(conn)
	}

	extensions := uniqueFold(attrs(root, "supportedExtension"))
	args = map[string]*llx.RawData{
		"host":                          llx.StringData(conn.Host()),
		"port":                          llx.IntData(conn.Port()),
		"transport":                     llx.StringData(string(conn.Transport())),
		"tlsVersion":                    llx.StringData(tlsVersion),
		"cipherSuite":                   llx.StringData(cipherSuite),
		"vendorName":                    llx.StringData(attr(root, "vendorName")),
		"vendorVersion":                 llx.StringData(vendorVersion),
		"product":                       llx.StringData(product),
		"supportedLdapVersions":         llx.ArrayData(versions, types.Int),
		"supportedControls":             llx.ArrayData(stringsToAny(uniqueFold(attrs(root, "supportedControl"))), types.String),
		"supportedExtensions":           llx.ArrayData(stringsToAny(extensions), types.String),
		"supportedFeatures":             llx.ArrayData(stringsToAny(uniqueFold(attrs(root, "supportedFeatures"))), types.String),
		"supportedSaslMechanisms":       llx.ArrayData(stringsToAny(uniqueFold(attrs(root, "supportedSASLMechanisms"))), types.String),
		"supportedCapabilities":         llx.ArrayData(stringsToAny(uniqueFold(attrs(root, "supportedCapabilities"))), types.String),
		"namingContexts":                llx.ArrayData(stringsToAny(attrs(root, "namingContexts")), types.String),
		"defaultNamingContext":          llx.StringData(attr(root, "defaultNamingContext")),
		"subschemaSubentry":             llx.StringData(attr(root, "subschemaSubentry")),
		"startTlsSupported":             llx.BoolData(containsFold(extensions, connection.OIDStartTLS)),
		"dnsHostName":                   llx.StringData(attr(root, "dnsHostName")),
		"domainFunctionality":           llx.IntDataPtr(parseIntPtr(attr(root, "domainFunctionality"))),
		"forestFunctionality":           llx.IntDataPtr(parseIntPtr(attr(root, "forestFunctionality"))),
		"domainControllerFunctionality": llx.IntDataPtr(parseIntPtr(attr(root, "domainControllerFunctionality"))),
	}
	return args, nil, nil
}

// openLDAPVersion reads the slapd version from the monitor backend, which
// publishes it in monitoredInfo. The connection reads it once. It returns ""
// when the monitor backend is not configured or not readable.
func openLDAPVersion(conn *connection.LdapConnection) string {
	return parseOpenLDAPVersion(conn.MonitoredInfo())
}

// parseOpenLDAPVersion extracts the version from a monitoredInfo value such
// as `OpenLDAP: slapd 2.6.10+dfsg-0ubuntu0.24.04.1 (Sep 23 2025 16:26:39)`.
func parseOpenLDAPVersion(info string) string {
	_, rest, ok := strings.Cut(info, "slapd ")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, " \t"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

func (r *mqlLdapServer) runProbe() (*connection.ProbeResult, error) {
	r.probeOnce.Do(func() {
		r.probe, r.probeErr = ldapConn(r.MqlRuntime).Probe()
	})
	return r.probe, r.probeErr
}

func (r *mqlLdapServer) anonymousBindAllowed() (bool, error) {
	p, err := r.runProbe()
	if err != nil {
		return false, err
	}
	return p.AnonymousBind, nil
}

func (r *mqlLdapServer) anonymousReadAllowed() (bool, error) {
	p, err := r.runProbe()
	if err != nil {
		return false, err
	}
	if p.AnonymousReadErr != nil {
		return false, p.AnonymousReadErr
	}
	if p.AnonymousRead == nil {
		r.AnonymousReadAllowed.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *p.AnonymousRead, nil
}

func (r *mqlLdapServer) unauthenticatedBindAllowed() (bool, error) {
	p, err := r.runProbe()
	if err != nil {
		return false, err
	}
	return p.UnauthenticatedBind, nil
}

func (r *mqlLdapServer) certificates() ([]any, error) {
	state, ok := ldapConn(r.MqlRuntime).TLSState()
	if !ok || len(state.PeerCertificates) == 0 {
		return []any{}, nil
	}
	var b strings.Builder
	for _, cert := range state.PeerCertificates {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}
	certs, err := r.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(b.String()),
	})
	if err != nil {
		return nil, err
	}
	list, err := r.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	return items, nil
}

// ldap.entries and ldap.entry

var entryAttributesRequest = []string{"*", "+"}

// defaultEntriesSizeLimit caps ldap.entries unless the query sets sizeLimit.
const defaultEntriesSizeLimit = 10000

func parseScope(scope string) (int, error) {
	switch strings.ToLower(scope) {
	case "", "sub", "subtree":
		return ldap.ScopeWholeSubtree, nil
	case "one", "onelevel", "single":
		return ldap.ScopeSingleLevel, nil
	case "base":
		return ldap.ScopeBaseObject, nil
	}
	return 0, fmt.Errorf("invalid scope %q: use base, one or sub", scope)
}

func initLdapEntries(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := ldapConn(runtime)
	baseDN := conn.BaseDN()
	if v, ok := args["baseDn"]; ok {
		if s, ok := v.Value.(string); ok && s != "" {
			baseDN = s
		}
	}
	filter := "(objectClass=*)"
	if v, ok := args["filter"]; ok {
		if s, ok := v.Value.(string); ok && s != "" {
			filter = s
		}
	}
	scope := "sub"
	if v, ok := args["scope"]; ok {
		if s, ok := v.Value.(string); ok && s != "" {
			scope = strings.ToLower(s)
		}
	}
	if _, err := parseScope(scope); err != nil {
		return nil, nil, err
	}
	sizeLimit := int64(defaultEntriesSizeLimit)
	if v, ok := args["sizeLimit"]; ok {
		if n, ok := v.Value.(int64); ok {
			if n < 0 {
				return nil, nil, fmt.Errorf("invalid sizeLimit %d: use 0 for no limit or a positive number", n)
			}
			sizeLimit = n
		}
	}
	if _, err := ldap.CompileFilter(filter); err != nil {
		return nil, nil, fmt.Errorf("invalid filter %q: %w", filter, err)
	}
	args["baseDn"] = llx.StringData(baseDN)
	args["filter"] = llx.StringData(filter)
	args["scope"] = llx.StringData(scope)
	args["sizeLimit"] = llx.IntData(sizeLimit)
	args["__id"] = llx.StringData(baseDN + "\x00" + scope + "\x00" + filter + "\x00" + strconv.FormatInt(sizeLimit, 10))
	return args, nil, nil
}

func (r *mqlLdapEntries) list() ([]any, error) {
	scope, err := parseScope(r.Scope.Data)
	if err != nil {
		return nil, err
	}
	// Each page is decoded as it arrives; the raw entries are not kept.
	res := []any{}
	err = ldapConn(r.MqlRuntime).SearchEach(r.BaseDn.Data, scope, r.Filter.Data, entryAttributesRequest, int(r.SizeLimit.Data),
		func(e *ldap.Entry) error {
			entry, err := newEntryResource(r.MqlRuntime, e)
			if err != nil {
				return err
			}
			res = append(res, entry)
			return nil
		})
	if err != nil {
		return nil, err
	}
	return res, nil
}

type mqlLdapEntryInternal struct {
	attrLock sync.Mutex
	// rawAttributes is the trimmed copy of the entry's attributes until
	// attributes() turns it into a dict.
	rawAttributes []*ldap.EntryAttribute
}

func newEntryResource(runtime *plugin.Runtime, e *ldap.Entry) (*mqlLdapEntry, error) {
	res, err := CreateResource(runtime, "ldap.entry", map[string]*llx.RawData{
		"__id":          llx.StringData(normalizeDN(e.DN)),
		"dn":            llx.StringData(e.DN),
		"objectClasses": llx.ArrayData(stringsToAny(attrs(e, "objectClass")), types.String),
		"createdAt":     llx.TimeDataPtr(firstTime(e, "createTimestamp", "whenCreated")),
		"modifiedAt":    llx.TimeDataPtr(firstTime(e, "modifyTimestamp", "whenChanged")),
	})
	if err != nil {
		return nil, err
	}
	entry := res.(*mqlLdapEntry)
	// A repeated DN returns the cached resource; keep its copy only while
	// attributes has not been read.
	entry.attrLock.Lock()
	if !entry.Attributes.IsSet() {
		entry.rawAttributes = trimAttributes(e)
	}
	entry.attrLock.Unlock()
	return entry, nil
}

// attributes builds the dict on first use and drops the trimmed copy.
func (r *mqlLdapEntry) attributes() (map[string]any, error) {
	r.attrLock.Lock()
	raw := r.rawAttributes
	r.rawAttributes = nil
	r.attrLock.Unlock()
	if raw == nil {
		entries, err := ldapConn(r.MqlRuntime).Search(r.Dn.Data, ldap.ScopeBaseObject, "(objectClass=*)", entryAttributesRequest)
		if err != nil {
			return nil, err
		}
		if len(entries) == 0 {
			return nil, llx.NotFound(fmt.Errorf("ldap.entry with dn %q not found", r.Dn.Data))
		}
		raw = trimAttributes(entries[0])
	}
	return attributesDict(raw), nil
}

func initLdapEntry(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	raw, ok := args["dn"]
	if !ok {
		return nil, nil, errors.New("ldap.entry needs a dn")
	}
	dn, ok := raw.Value.(string)
	if !ok || dn == "" {
		return nil, nil, errors.New("ldap.entry needs a dn")
	}
	entries, err := ldapConn(runtime).Search(dn, ldap.ScopeBaseObject, "(objectClass=*)", entryAttributesRequest)
	if err != nil {
		return nil, nil, err
	}
	if len(entries) == 0 {
		return nil, nil, fmt.Errorf("ldap.entry with dn %q not found", dn)
	}
	res, err := newEntryResource(runtime, entries[0])
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

func (r *mqlLdapEntry) id() (string, error) {
	return normalizeDN(r.Dn.Data), nil
}

func (r *mqlLdapServer) id() (string, error) {
	return r.Host.Data + ":" + strconv.FormatInt(r.Port.Data, 10), nil
}
