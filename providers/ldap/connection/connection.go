// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Connection options, as stored on the inventory config.
const (
	OptionHost     = "host"
	OptionPort     = "port"
	OptionBindDN   = "bind-dn"
	OptionBaseDN   = "base-dn"
	OptionLDAPS    = "ldaps"
	OptionStartTLS = "starttls"
	OptionCACert   = "ca-cert"
	OptionInsecure = "insecure"
)

// Transport is how the provider talks to the server.
type Transport string

const (
	TransportLDAP     Transport = "ldap"
	TransportLDAPS    Transport = "ldaps"
	TransportStartTLS Transport = "starttls"
)

// OIDStartTLS is the StartTLS extended operation (RFC 4511 section 4.14).
const OIDStartTLS = "1.3.6.1.4.1.1466.20037"

// OIDWhoAmI is the Who am I? extended operation (RFC 4532).
const OIDWhoAmI = "1.3.6.1.4.1.4203.1.11.3"

const (
	dialTimeout    = 30 * time.Second
	requestTimeout = 2 * time.Minute
	// PageSize is the page size of paged searches (RFC 2696).
	PageSize = 500
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/ldap.json so the CLI and generated docs can list what
// the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{Name: "ldap", Title: "LDAP Directory", Family: []string{"ldap"}, Kind: []string{"api"}, Runtime: []string{"ldap"}},
}

// PlatformByName returns the catalog entry with the given name.
func PlatformByName(name string) *plugin.PlatformInfo {
	for _, p := range Platforms {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// Settings are the parsed connection options.
type Settings struct {
	Host      string
	Port      int
	Transport Transport
	BindDN    string
	BaseDN    string
	Insecure  bool
	RootCAs   *x509.CertPool
}

// ParseSettings reads the connection options. The host may also be given as
// an ldap:// or ldaps:// URL, which sets the transport and port.
func ParseSettings(opts map[string]string) (*Settings, error) {
	s := &Settings{
		BindDN:   opts[OptionBindDN],
		BaseDN:   opts[OptionBaseDN],
		Insecure: isTrue(opts[OptionInsecure]),
	}

	host := strings.TrimSpace(opts[OptionHost])
	if host == "" {
		return nil, errors.New("missing --host: name the LDAP server to connect to")
	}
	urlTransport := Transport("")
	urlPort := 0
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err != nil {
			return nil, fmt.Errorf("invalid --host %q: %w", host, err)
		}
		switch strings.ToLower(u.Scheme) {
		case "ldap":
			urlTransport = TransportLDAP
		case "ldaps":
			urlTransport = TransportLDAPS
		default:
			return nil, fmt.Errorf("invalid --host %q: the scheme must be ldap or ldaps", host)
		}
		host = u.Hostname()
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil {
				return nil, fmt.Errorf("invalid port in --host %q", opts[OptionHost])
			}
			urlPort = n
		}
	}
	s.Host = host

	ldaps := isTrue(opts[OptionLDAPS])
	startTLS := isTrue(opts[OptionStartTLS])
	switch {
	case ldaps && startTLS:
		return nil, errors.New("--ldaps and --starttls are mutually exclusive")
	case startTLS && urlTransport == TransportLDAPS:
		return nil, errors.New("--starttls cannot be combined with an ldaps:// host")
	case ldaps || urlTransport == TransportLDAPS:
		s.Transport = TransportLDAPS
	case startTLS:
		s.Transport = TransportStartTLS
	default:
		s.Transport = TransportLDAP
	}

	switch {
	case opts[OptionPort] != "" && opts[OptionPort] != "0":
		n, err := strconv.Atoi(opts[OptionPort])
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid --port %q: must be between 1 and 65535", opts[OptionPort])
		}
		s.Port = n
	case urlPort != 0:
		s.Port = urlPort
	case s.Transport == TransportLDAPS:
		s.Port = 636
	default:
		s.Port = 389
	}

	if ca := opts[OptionCACert]; ca != "" {
		pool, err := loadCACert(ca)
		if err != nil {
			return nil, err
		}
		s.RootCAs = pool
	}
	return s, nil
}

// loadCACert reads a CA certificate given as PEM text or as a path to a PEM
// file.
func loadCACert(value string) (*x509.CertPool, error) {
	data := []byte(value)
	if !strings.Contains(value, "-----BEGIN") {
		b, err := os.ReadFile(value)
		if err != nil {
			return nil, fmt.Errorf("cannot read --ca-cert: %w", err)
		}
		data = b
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("--ca-cert holds no PEM certificate")
	}
	return pool, nil
}

func isTrue(v string) bool {
	b, err := strconv.ParseBool(v)
	return err == nil && b
}

// TLSConfig is the TLS configuration for LDAPS and StartTLS.
func (s *Settings) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         s.Host,
		RootCAs:            s.RootCAs,
		InsecureSkipVerify: s.Insecure, //nolint:gosec // user-controlled flag (-k)
	}
}

// Dial opens a connection over the configured transport, without binding.
func (s *Settings) Dial() (*ldap.Conn, error) {
	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	opts := []ldap.DialOpt{ldap.DialWithDialer(&net.Dialer{Timeout: dialTimeout})}
	scheme := "ldap"
	if s.Transport == TransportLDAPS {
		scheme = "ldaps"
		opts = append(opts, ldap.DialWithTLSConfig(s.TLSConfig()))
	}
	conn, err := ldap.DialURL(scheme+"://"+addr, opts...)
	if err != nil {
		return nil, plugin.ClassifyTransport(fmt.Errorf("cannot connect to %s: %w", addr, err))
	}
	conn.SetTimeout(requestTimeout)
	if s.Transport == TransportStartTLS {
		if err := conn.StartTLS(s.TLSConfig()); err != nil {
			conn.Close()
			return nil, fmt.Errorf("StartTLS with %s failed: %w", addr, err)
		}
	}
	return conn, nil
}

// LdapConnection is a bound connection to an LDAP server.
type LdapConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	settings *Settings
	conn     client
	rootDSE  *ldap.Entry
	baseDN   string

	authzOnce sync.Once
	authzID   *string
	authzErr  error

	monitorLock sync.Mutex
	monitorDone bool
	monitorInfo string
}

func NewLdapConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*LdapConnection, error) {
	settings, err := ParseSettings(conf.Options)
	if err != nil {
		return nil, err
	}

	password := ""
	if cred, err := vault.GetPassword(conf.Credentials); err == nil && cred != nil {
		password = string(cred.Secret)
		if settings.BindDN == "" {
			settings.BindDN = cred.User
		}
	}

	conn, err := settings.Dial()
	if err != nil {
		return nil, err
	}

	if settings.BindDN != "" {
		if password == "" {
			conn.Close()
			return nil, errors.New("--bind-dn needs a password: pass --password or set LDAP_BIND_PASSWORD")
		}
		if settings.Transport == TransportLDAP {
			log.Warn().Str("host", settings.Host).Msg("binding over plain LDAP sends the password unencrypted; use --ldaps or --starttls")
		}
		if err := conn.Bind(settings.BindDN, password); err != nil {
			conn.Close()
			return nil, ClassifyError(fmt.Errorf("bind as %s failed: %w", settings.BindDN, err))
		}
	}

	c := &LdapConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		settings:   settings,
		conn:       conn,
	}

	if err := c.readRootDSE(); err != nil {
		conn.Close()
		return nil, err
	}
	c.baseDN = settings.BaseDN
	if c.baseDN == "" {
		c.baseDN = DefaultBaseDN(c.rootDSE)
	}
	return c, nil
}

// rootDSEAttributes are read explicitly, because Active Directory returns
// only some of them for `*`.
var rootDSEAttributes = []string{
	"*", "+",
	"objectClass", "namingContexts", "defaultNamingContext", "subschemaSubentry",
	"supportedLDAPVersion", "supportedControl", "supportedExtension", "supportedFeatures",
	"supportedSASLMechanisms", "supportedCapabilities", "vendorName", "vendorVersion",
	"dnsHostName", "domainFunctionality", "forestFunctionality", "domainControllerFunctionality",
	"configContext", "monitorContext",
}

func (c *LdapConnection) readRootDSE() error {
	req := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", rootDSEAttributes, nil)
	res, err := c.conn.Search(req)
	if err != nil {
		return ClassifyError(fmt.Errorf("reading the root DSE: %w", err))
	}
	if len(res.Entries) == 0 {
		return errors.New("the server returned no root DSE")
	}
	c.rootDSE = res.Entries[0]
	return nil
}

// DefaultBaseDN picks the default naming context, otherwise the first naming
// context.
func DefaultBaseDN(rootDSE *ldap.Entry) string {
	if rootDSE == nil {
		return ""
	}
	if v := rootDSE.GetAttributeValue("defaultNamingContext"); v != "" {
		return v
	}
	for _, nc := range rootDSE.GetAttributeValues("namingContexts") {
		if nc != "" {
			return nc
		}
	}
	return ""
}

func (c *LdapConnection) Name() string            { return "ldap" }
func (c *LdapConnection) Asset() *inventory.Asset { return c.asset }
func (c *LdapConnection) Settings() *Settings     { return c.settings }
func (c *LdapConnection) RootDSE() *ldap.Entry    { return c.rootDSE }
func (c *LdapConnection) BaseDN() string          { return c.baseDN }
func (c *LdapConnection) Host() string            { return c.settings.Host }
func (c *LdapConnection) Port() int               { return c.settings.Port }
func (c *LdapConnection) Transport() Transport    { return c.settings.Transport }
func (c *LdapConnection) TLSState() (tls.ConnectionState, bool) {
	return c.conn.TLSConnectionState()
}

// AuthzID runs the Who am I? extended operation once. It returns nil when the
// server does not support it.
func (c *LdapConnection) AuthzID() (*string, error) {
	c.authzOnce.Do(func() {
		if !HasValue(c.rootDSE.GetAttributeValues("supportedExtension"), OIDWhoAmI) {
			return
		}
		res, err := c.conn.WhoAmI(nil)
		if err != nil {
			c.authzErr = ClassifyError(fmt.Errorf("who am I: %w", err))
			return
		}
		id := res.AuthzID
		c.authzID = &id
	})
	return c.authzID, c.authzErr
}

// MonitoredInfo reads monitoredInfo from the OpenLDAP monitor backend once
// per connection. It returns "" when the backend is not configured or not
// readable. A transient failure is not remembered, so the next call retries.
func (c *LdapConnection) MonitoredInfo() string {
	c.monitorLock.Lock()
	defer c.monitorLock.Unlock()
	if c.monitorDone {
		return c.monitorInfo
	}
	monitor := c.rootDSE.GetEqualFoldAttributeValue("monitorContext")
	if monitor == "" {
		c.monitorDone = true
		return ""
	}
	entries, err := c.SearchOptional(monitor, ldap.ScopeBaseObject, "(objectClass=*)", []string{"monitoredInfo"})
	if err != nil {
		if errors.Is(err, llx.ErrTargetUnavailable) || ldap.IsErrorAnyOf(err, ldap.ErrorNetwork, ldap.LDAPResultTimeout) {
			log.Debug().Err(err).Msg("monitor backend not reachable, retrying on the next read")
			return ""
		}
		c.monitorDone = true
		return ""
	}
	c.monitorDone = true
	if len(entries) > 0 {
		c.monitorInfo = entries[0].GetEqualFoldAttributeValue("monitoredInfo")
	}
	return c.monitorInfo
}

// Search runs a paged search and returns every entry. Referrals are not
// chased. Prefer SearchEach for large result sets: Search holds every entry.
func (c *LdapConnection) Search(baseDN string, scope int, filter string, attributes []string) ([]*ldap.Entry, error) {
	var res []*ldap.Entry
	err := c.SearchEach(baseDN, scope, filter, attributes, 0, func(e *ldap.Entry) error {
		res = append(res, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// ErrSizeLimit is returned when a search finds more entries than the caller's
// limit.
var ErrSizeLimit = errors.New("search size limit")

// SearchEach runs a paged search (RFC 2696) and hands each entry to fn as its
// page arrives, so a caller that decodes entries does not hold every raw
// entry at once. limit caps the entries handed to fn: more matches fail the
// search with an error that wraps ErrSizeLimit; 0 means no cap. Referrals are
// not chased.
func (c *LdapConnection) SearchEach(baseDN string, scope int, filter string, attributes []string, limit int, fn func(*ldap.Entry) error) error {
	return searchEach(c.conn, baseDN, scope, filter, attributes, limit, fn)
}

// searcher is the part of *ldap.Conn that searchEach needs.
type searcher interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
}

// client is the part of *ldap.Conn that a bound connection uses.
type client interface {
	searcher
	WhoAmI([]ldap.Control) (*ldap.WhoAmIResult, error)
	TLSConnectionState() (tls.ConnectionState, bool)
}

func searchEach(conn searcher, baseDN string, scope int, filter string, attributes []string, limit int, fn func(*ldap.Entry) error) error {
	paging := ldap.NewControlPaging(PageSize)
	req := ldap.NewSearchRequest(baseDN, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attributes,
		[]ldap.Control{paging})
	seen := 0
	// abandon tells the server to drop the paged result set when the search
	// stops before the last page.
	abandon := func() {
		paging.PagingSize = 0
		if _, err := conn.Search(req); err != nil {
			log.Debug().Err(err).Str("base", baseDN).Msg("abandoning a paged search")
		}
	}
	for {
		res, err := conn.Search(req)
		if res != nil {
			for _, e := range res.Entries {
				seen++
				if limit > 0 && seen > limit {
					abandon()
					return fmt.Errorf("search of %q with filter %s found more than %d entries: narrow the filter or the base DN, or raise sizeLimit: %w",
						baseDN, filter, limit, ErrSizeLimit)
				}
				if ferr := fn(e); ferr != nil {
					if err == nil {
						abandon()
					}
					return ferr
				}
			}
		}
		if err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
				return ClassifyError(fmt.Errorf("search of %q with filter %s: the server's size limit was reached after %d entries; raise the size limit for the bind DN (olcLimits on OpenLDAP, nsSizeLimit on 389 Directory Server, MaxPageSize on Active Directory): %w",
					baseDN, filter, seen, err))
			}
			return ClassifyError(fmt.Errorf("search of %q with filter %s: %w", baseDN, filter, err))
		}
		if res == nil {
			return llx.Unavailable(fmt.Errorf("search of %q with filter %s: no response", baseDN, filter))
		}
		ctrl, ok := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok || len(ctrl.Cookie) == 0 {
			return nil
		}
		paging.SetCookie(ctrl.Cookie)
	}
}

// SearchOptional is Search for data that may not exist, such as the
// configuration or monitor backend: no such object and a referral return no
// entries instead of an error. A refusal is still an error (ADR 046), which
// IsRefusal recognizes.
func (c *LdapConnection) SearchOptional(baseDN string, scope int, filter string, attributes []string) ([]*ldap.Entry, error) {
	entries, err := c.Search(baseDN, scope, filter, attributes)
	if err != nil {
		if IsAbsent(err) {
			log.Debug().Err(err).Str("base", baseDN).Msg("skipping an optional search")
			return nil, nil
		}
		return nil, err
	}
	return entries, nil
}

// IsAbsent reports whether a search failed because its base does not exist
// or is held by another server.
func IsAbsent(err error) bool {
	return ldap.IsErrorAnyOf(err, ldap.LDAPResultNoSuchObject, ldap.LDAPResultReferral)
}

// IsRefusal reports whether the server refused a search to these
// credentials. Active Directory answers an anonymous search with an
// operations error that asks for a bind.
func IsRefusal(err error) bool {
	return ldap.IsErrorAnyOf(err, ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultUnwillingToPerform,
		ldap.LDAPResultOperationsError, ldap.LDAPResultConfidentialityRequired, ldap.LDAPResultStrongAuthRequired)
}

// ClassifyError maps an LDAP result code to an error kind (ADR 046).
func ClassifyError(err error) error {
	if err == nil {
		return nil
	}
	var lerr *ldap.Error
	if !errors.As(err, &lerr) {
		return err
	}
	switch lerr.ResultCode {
	case ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInappropriateAuthentication:
		return llx.Unauthenticated(err)
	case ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultConfidentialityRequired,
		ldap.LDAPResultStrongAuthRequired:
		return llx.Forbidden(err)
	case ldap.LDAPResultNoSuchObject:
		return llx.NotFound(err)
	case ldap.LDAPResultBusy, ldap.LDAPResultUnavailable:
		return llx.Unavailable(err)
	}
	return plugin.ClassifyTransport(err)
}

// HasValue reports whether values holds want, ignoring case.
func HasValue(values []string, want string) bool {
	for _, v := range values {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

// ProbeResult is what the credential-free probe connections found.
type ProbeResult struct {
	AnonymousBind bool
	// AnonymousRead is nil when it was not tested, which is when no base DN is
	// known, or when the test failed; AnonymousReadErr then says why.
	AnonymousRead       *bool
	AnonymousReadErr    error
	UnauthenticatedBind bool
}

// unauthenticatedProbeDN is the name sent with an empty password. It names
// no entry, so a server that accepts the bind does so without checking it.
const unauthenticatedProbeDN = "cn=mql-unauthenticated-bind-probe"

// probeClient is the part of *ldap.Conn that the probe needs.
type probeClient interface {
	searcher
	UnauthenticatedBind(username string) error
	Close() error
}

// Probe opens fresh connections that send no credentials: an anonymous bind,
// a search of the base DN, and an unauthenticated bind.
func (c *LdapConnection) Probe() (*ProbeResult, error) {
	return probe(func() (probeClient, error) { return c.settings.Dial() }, c.baseDN)
}

func probe(dial func() (probeClient, error), baseDN string) (*ProbeResult, error) {
	res := &ProbeResult{}

	conn, err := dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	reader := conn
	if err := conn.UnauthenticatedBind(""); err == nil {
		res.AnonymousBind = true
	} else if !isBindRefusal(err) {
		return nil, ClassifyError(fmt.Errorf("anonymous bind probe: %w", err))
	} else {
		// A connection that never sent a bind is anonymous too (RFC 4513
		// section 4), and a server that refuses the anonymous bind may still
		// answer it.
		reader, err = dial()
		if err != nil {
			return nil, err
		}
		defer reader.Close()
	}
	if baseDN != "" {
		res.AnonymousRead, res.AnonymousReadErr = anonymousRead(reader, baseDN)
	}

	conn2, err := dial()
	if err != nil {
		return nil, err
	}
	defer conn2.Close()
	if err := conn2.UnauthenticatedBind(unauthenticatedProbeDN); err == nil {
		res.UnauthenticatedBind = true
	} else if !isBindRefusal(err) {
		return nil, ClassifyError(fmt.Errorf("unauthenticated bind probe: %w", err))
	}
	return res, nil
}

// anonymousRead reports whether a connection without credentials can read an
// entry of the base DN. It returns an error when the server neither returned
// an entry nor refused the search.
func anonymousRead(conn searcher, baseDN string) (*bool, error) {
	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 30, false,
		"(objectClass=*)", []string{"1.1"}, nil)
	sr, err := conn.Search(req)
	allowed := sr != nil && len(sr.Entries) > 0 &&
		(err == nil || ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded))
	if allowed || err == nil || IsRefusal(err) || IsAbsent(err) || ldap.IsErrorAnyOf(err,
		ldap.LDAPResultInappropriateAuthentication, ldap.LDAPResultInvalidCredentials) {
		return &allowed, nil
	}
	return nil, ClassifyError(fmt.Errorf("anonymous read probe: %w", err))
}

// isBindRefusal reports whether a bind failed because the server refused it,
// as opposed to a transport failure.
func isBindRefusal(err error) bool {
	var lerr *ldap.Error
	if !errors.As(err, &lerr) {
		return false
	}
	return lerr.ResultCode != ldap.ErrorNetwork && lerr.ResultCode != ldap.LDAPResultTimeout &&
		lerr.ResultCode < ldap.ErrorNetwork
}

// PlatformID identifies a directory server by host and port.
func PlatformID(host string, port int) string {
	return "//platformid.api.mondoo.app/runtime/ldap/host/" + strings.ToLower(host) + "/port/" + strconv.Itoa(port)
}
