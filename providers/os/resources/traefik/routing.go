// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"slices"
	"strconv"
	"strings"
)

// Routing is the dynamic configuration one provider source supplies: one
// file of the file provider, or the labels of one container.
type Routing struct {
	Routers           []RouterConfig
	Services          []ServiceConfig
	Middlewares       []MiddlewareConfig
	ServersTransports []ServersTransportConfig
	TLSOptions        []TLSOptionConfig
	TLSCertificates   []TLSCertificateConfig
	TLSStores         []TLSStoreConfig
}

// RouterConfig is an HTTP, TCP or UDP router.
type RouterConfig struct {
	Name     string
	Protocol string
	// EntryPoints are as written; empty for the default entry points.
	EntryPoints []string
	Rule        string
	Priority    int64
	// Service and Middlewares are as written, possibly qualified with a
	// provider (`name@docker`).
	Service     string
	Middlewares []string

	TLS                         bool
	TLSPassthrough              bool
	TLSCertResolver, TLSOptions string
	TLSDomains                  []string
}

// ServiceConfig is an HTTP, TCP or UDP service.
type ServiceConfig struct {
	Name     string
	Protocol string
	// Type is the kind of service: loadBalancer, weighted, mirroring,
	// failover or highestRandomWeight.
	Type string
	// Servers are the URLs (HTTP) or addresses (TCP, UDP) of a load
	// balancer's servers.
	Servers []string
	// Services are the services a weighted, mirroring, failover or
	// highestRandomWeight service sends requests to, as written.
	Services        []string
	PassHostHeader  *bool
	HealthCheck     bool
	HealthCheckPath string
	StickyCookie    bool
	CookieSecure    bool
	CookieHTTPOnly  bool
	CookieSameSite  string
	// ServersTransport is as written.
	ServersTransport string
}

// MiddlewareConfig is an HTTP or TCP middleware.
type MiddlewareConfig struct {
	Name     string
	Protocol string
	// Type is the kind of middleware (basicAuth, headers, ipAllowList, ...);
	// `plugin.<name>` for a plugin.
	Type string
	// Settings are the options under the middleware's type, see
	// Keys.Settings.
	Settings map[string]any
	// Chain are the middlewares a chain middleware applies, in order.
	Chain []string
}

// ServersTransportConfig is how Traefik connects to the servers of a
// service.
type ServersTransportConfig struct {
	Name               string
	Protocol           string
	ServerName         string
	InsecureSkipVerify bool
	RootCAs            []string
	// Certificates are the client certificates Traefik presents.
	Certificates []string
	MinVersion   string
	DisableHTTP2 bool
}

// TLSOptionConfig is a set of TLS settings for routers.
type TLSOptionConfig struct {
	Name                   string
	MinVersion, MaxVersion string
	CipherSuites           []string
	CurvePreferences       []string
	ClientAuthType         string
	ClientAuthCAFiles      []string
	SNIStrict              bool
	ALPNProtocols          []string
	DisableSessionTickets  bool
	// Implicit marks the `default` option Traefik uses when no
	// configuration declares it.
	Implicit bool
}

// TLSCertificateConfig is a certificate the file provider adds to TLS
// stores. CertFile and KeyFile are each a path or inline PEM content.
type TLSCertificateConfig struct {
	// Source is the file that declares the certificate, Index its position
	// in that file's list.
	Source            string
	Index             int
	CertFile, KeyFile string
	Stores            []string
}

// TLSStoreConfig is a TLS certificate store.
type TLSStoreConfig struct {
	Name                         string
	DefaultCertFile              string
	DefaultGeneratedCertResolver string
	DefaultGeneratedCertDomain   string
}

// Traefik's TLS defaults.
const (
	DefaultTLSMinVersion     = "VersionTLS12"
	DefaultClientAuthType    = "NoClientCert"
	DefaultTLSOptionName     = "default"
	defaultPassHostHeader    = true
	DefaultTLSStoreName      = "default"
	serviceTypeLoadBalancer  = "loadBalancer"
	serviceTypeWeighted      = "weighted"
	serviceTypeMirroring     = "mirroring"
	serviceTypeFailover      = "failover"
	serviceTypeHighestRandom = "highestRandomWeight"
)

// middlewareTypes are the middlewares Traefik's dynamic configuration
// declares, as Traefik names them, by protocol.
var middlewareTypes = map[string][]string{
	"http": {
		"addPrefix", "basicAuth", "buffering", "chain", "circuitBreaker", "compress",
		"contentType", "digestAuth", "encodedCharacters", "errors", "forwardAuth", "grpcWeb",
		"headers", "inFlightReq", "ipAllowList", "ipWhiteList", "passTLSClientCert",
		"rateLimit", "redirectRegex", "redirectScheme", "replacePath", "replacePathRegex",
		"retry", "stripPrefix", "stripPrefixRegex",
	},
	"tcp": {"inFlightConn", "ipAllowList", "ipWhiteList"},
}

// NewRouting reads one source's dynamic configuration keys. names gives
// the names of routers, services and the rest as written, see NameCase.
func NewRouting(k Keys, names NameCase) Routing {
	var r Routing
	for _, proto := range []string{"http", "tcp", "udp"} {
		for _, name := range k.Names(proto + ".routers") {
			r.Routers = append(r.Routers, newRouterConfig(k, proto, name, names))
		}
		for _, name := range k.Names(proto + ".services") {
			r.Services = append(r.Services, newServiceConfig(k, proto, name, names))
		}
	}
	for _, proto := range []string{"http", "tcp"} {
		section := proto + ".middlewares"
		for _, name := range k.Names(section) {
			p := section + "." + name
			mw := MiddlewareConfig{
				Name:     names.Name(section, name),
				Protocol: proto,
				Type:     middlewareType(k, p, proto, names),
			}
			if typ, plugin := strings.CutPrefix(mw.Type, "plugin."); plugin {
				mw.Settings = k.Settings(p+".plugin."+strings.ToLower(typ), names)
			} else if mw.Type != "" {
				mw.Settings = k.Settings(p+"."+strings.ToLower(mw.Type), names)
			}
			if mw.Type == "chain" {
				mw.Chain = k.List(p + ".chain.middlewares")
			}
			r.Middlewares = append(r.Middlewares, mw)
		}
		section = proto + ".serverstransports"
		for _, name := range k.Names(section) {
			r.ServersTransports = append(r.ServersTransports, newServersTransport(k, proto, name, names))
		}
	}
	for _, name := range k.Names("tls.options") {
		p := "tls.options." + name
		r.TLSOptions = append(r.TLSOptions, TLSOptionConfig{
			Name:                  names.Name("tls.options", name),
			MinVersion:            k.str(p+".minversion", DefaultTLSMinVersion),
			MaxVersion:            k[p+".maxversion"],
			CipherSuites:          k.List(p + ".ciphersuites"),
			CurvePreferences:      k.List(p + ".curvepreferences"),
			ClientAuthType:        k.str(p+".clientauth.clientauthtype", DefaultClientAuthType),
			ClientAuthCAFiles:     k.List(p + ".clientauth.cafiles"),
			SNIStrict:             k.Bool(p+".snistrict", false),
			ALPNProtocols:         k.List(p + ".alpnprotocols"),
			DisableSessionTickets: k.Bool(p+".disablesessiontickets", false),
		})
	}
	for i := 0; ; i++ {
		p := "tls.certificates[" + strconv.Itoa(i) + "]"
		if !k.Has(p) {
			break
		}
		r.TLSCertificates = append(r.TLSCertificates, TLSCertificateConfig{
			Index:    i,
			CertFile: k[p+".certfile"],
			KeyFile:  k[p+".keyfile"],
			Stores:   k.List(p + ".stores"),
		})
	}
	for _, name := range k.Names("tls.stores") {
		p := "tls.stores." + name
		r.TLSStores = append(r.TLSStores, TLSStoreConfig{
			Name:                         names.Name("tls.stores", name),
			DefaultCertFile:              k[p+".defaultcertificate.certfile"],
			DefaultGeneratedCertResolver: k[p+".defaultgeneratedcert.resolver"],
			DefaultGeneratedCertDomain:   k[p+".defaultgeneratedcert.domain.main"],
		})
	}
	return r
}

func newRouterConfig(k Keys, proto, name string, names NameCase) RouterConfig {
	section := proto + ".routers"
	p := section + "." + name
	r := RouterConfig{
		Name:        names.Name(section, name),
		Protocol:    proto,
		EntryPoints: k.List(p + ".entrypoints"),
		Service:     k[p+".service"],
	}
	if proto == "udp" {
		return r
	}
	r.Rule = k[p+".rule"]
	r.Middlewares = k.List(p + ".middlewares")
	if prio, err := strconv.ParseInt(k[p+".priority"], 10, 64); err == nil {
		r.Priority = prio
	}
	if t := p + ".tls"; k.Enabled(t) {
		r.TLS = true
		r.TLSCertResolver = k[t+".certresolver"]
		r.TLSOptions = k[t+".options"]
		r.TLSDomains = k.domains(t + ".domains")
		if proto == "tcp" {
			r.TLSPassthrough = k.Bool(t+".passthrough", false)
		}
	}
	return r
}

func newServiceConfig(k Keys, proto, name string, names NameCase) ServiceConfig {
	section := proto + ".services"
	p := section + "." + name
	s := ServiceConfig{Name: names.Name(section, name), Protocol: proto}
	switch {
	case k.Has(p + ".loadbalancer"):
		s.Type = serviceTypeLoadBalancer
		lb := p + ".loadbalancer"
		field := ".url"
		if proto != "http" {
			field = ".address"
		}
		for i := 0; ; i++ {
			sp := lb + ".servers[" + strconv.Itoa(i) + "]"
			if !k.Has(sp) {
				break
			}
			if v := k[sp+field]; v != "" {
				s.Servers = append(s.Servers, v)
			}
		}
		s.ServersTransport = k[lb+".serverstransport"]
		if proto == "http" {
			s.PassHostHeader = boolPtr(k.Bool(lb+".passhostheader", defaultPassHostHeader))
			if k.Enabled(lb + ".healthcheck") {
				s.HealthCheck = true
				s.HealthCheckPath = k[lb+".healthcheck.path"]
			}
			s.readSticky(k, lb)
		} else if proto == "tcp" && k.Enabled(lb+".healthcheck") {
			s.HealthCheck = true
		}
	case k.Has(p + ".weighted"):
		s.Type = serviceTypeWeighted
		s.Services = k.nameList(p+".weighted.services", ".name")
		s.readSticky(k, p+".weighted")
		s.HealthCheck = k.Enabled(p + ".weighted.healthcheck")
	case k.Has(p + ".highestrandomweight"):
		s.Type = serviceTypeHighestRandom
		s.Services = k.nameList(p+".highestrandomweight.services", ".name")
	case k.Has(p + ".mirroring"):
		s.Type = serviceTypeMirroring
		if main := k[p+".mirroring.service"]; main != "" {
			s.Services = append(s.Services, main)
		}
		s.Services = append(s.Services, k.nameList(p+".mirroring.mirrors", ".name")...)
	case k.Has(p + ".failover"):
		s.Type = serviceTypeFailover
		for _, f := range []string{".failover.service", ".failover.fallback"} {
			if v := k[p+f]; v != "" {
				s.Services = append(s.Services, v)
			}
		}
	}
	return s
}

func (s *ServiceConfig) readSticky(k Keys, p string) {
	c := p + ".sticky.cookie"
	if !k.Enabled(c) {
		return
	}
	s.StickyCookie = true
	s.CookieSecure = k.Bool(c+".secure", false)
	s.CookieHTTPOnly = k.Bool(c+".httponly", false)
	s.CookieSameSite = k[c+".samesite"]
}

// nameList reads one field of each element of a list of sections.
func (k Keys) nameList(key, field string) []string {
	var out []string
	for i := 0; ; i++ {
		p := key + "[" + strconv.Itoa(i) + "]"
		if !k.Has(p) {
			return out
		}
		if v := k[p+field]; v != "" {
			out = append(out, v)
		}
	}
}

// middlewareType returns which kind of middleware the section at p
// declares, "" when it declares none Traefik knows.
func middlewareType(k Keys, p, proto string, names NameCase) string {
	for _, t := range middlewareTypes[proto] {
		if k.Has(p + "." + strings.ToLower(t)) {
			return t
		}
	}
	if proto == "http" {
		if plugins := k.Names(p + ".plugin"); len(plugins) > 0 {
			return "plugin." + names.Name(p+".plugin", plugins[0])
		}
	}
	return ""
}

func newServersTransport(k Keys, proto, name string, names NameCase) ServersTransportConfig {
	section := proto + ".serverstransports"
	p := section + "." + name
	tls := p
	if proto == "tcp" {
		tls = p + ".tls"
	}
	st := ServersTransportConfig{
		Name:               names.Name(section, name),
		Protocol:           proto,
		ServerName:         k[tls+".servername"],
		InsecureSkipVerify: k.Bool(tls+".insecureskipverify", false),
		RootCAs:            k.List(tls + ".rootcas"),
		Certificates:       k.nameList(tls+".certificates", ".certfile"),
		MinVersion:         k[tls+".minversion"],
	}
	if proto == "http" {
		st.DisableHTTP2 = k.Bool(p+".disablehttp2", false)
	}
	return st
}

// Merged is the file provider's dynamic configuration: every file's
// routing, merged the way Traefik merges them.
type Merged struct {
	Routing
	// Sources maps each declaration, see SourceKey, to the source that
	// declares it.
	Sources map[string]string
	// Duplicates are the declarations Traefik skips because an earlier
	// source declares the same name.
	Duplicates []string
}

// SourceKey is the key of Merged.Sources for one declaration.
func SourceKey(kind, protocol, name string) string {
	return kind + "/" + protocol + "/" + name
}

// NamedRouting is the routing of one source: a file of the file provider,
// or a container whose labels declare it.
type NamedRouting struct {
	Source string
	Routing
}

// Merge merges the routing of a provider's sources in the order Traefik
// reads them. Traefik keeps the first declaration of a name and skips later
// ones; TLS certificates are all kept.
func Merge(parts []NamedRouting) Merged {
	m := Merged{Sources: map[string]string{}}
	seen := func(kind, proto, name, source string) bool {
		key := SourceKey(kind, proto, name)
		if _, ok := m.Sources[key]; ok {
			m.Duplicates = append(m.Duplicates, source+": "+kind+" "+name+" is skipped because "+m.Sources[key]+" declares it first")
			return true
		}
		m.Sources[key] = source
		return false
	}
	for _, p := range parts {
		for _, r := range p.Routers {
			if !seen("router", r.Protocol, r.Name, p.Source) {
				m.Routers = append(m.Routers, r)
			}
		}
		for _, s := range p.Services {
			if !seen("service", s.Protocol, s.Name, p.Source) {
				m.Services = append(m.Services, s)
			}
		}
		for _, mw := range p.Middlewares {
			if !seen("middleware", mw.Protocol, mw.Name, p.Source) {
				m.Middlewares = append(m.Middlewares, mw)
			}
		}
		for _, st := range p.ServersTransports {
			if !seen("serversTransport", st.Protocol, st.Name, p.Source) {
				m.ServersTransports = append(m.ServersTransports, st)
			}
		}
		for _, o := range p.TLSOptions {
			if !seen("tlsOption", "tls", o.Name, p.Source) {
				m.TLSOptions = append(m.TLSOptions, o)
			}
		}
		for _, s := range p.TLSStores {
			if !seen("tlsStore", "tls", s.Name, p.Source) {
				m.TLSStores = append(m.TLSStores, s)
			}
		}
		for _, c := range p.TLSCertificates {
			c.Source = p.Source
			m.TLSCertificates = append(m.TLSCertificates, c)
		}
	}
	return m
}

// WithDefaultTLSOption adds the `default` TLS option Traefik creates when no
// configuration declares one.
func WithDefaultTLSOption(opts []TLSOptionConfig) []TLSOptionConfig {
	if slices.ContainsFunc(opts, func(o TLSOptionConfig) bool { return o.Name == DefaultTLSOptionName }) {
		return opts
	}
	return append(opts, TLSOptionConfig{
		Name:           DefaultTLSOptionName,
		MinVersion:     DefaultTLSMinVersion,
		ClientAuthType: DefaultClientAuthType,
		Implicit:       true,
	})
}

// MiddlewareRef names a middleware and the provider that declares it.
type MiddlewareRef struct {
	Name, Provider string
}

// ExpandChains returns the middlewares Traefik applies for a list of
// references made by a declaration of provider: a chain is replaced with the
// middlewares it wraps, at any depth. Names in a chain are qualified with the
// chain's own provider. Each middleware is listed once, at its first use,
// which also ends chains that contain themselves. chain returns the
// references of a chain middleware, and false for any other middleware.
func ExpandChains(refs []string, provider string, chain func(MiddlewareRef) ([]string, bool)) []MiddlewareRef {
	var out []MiddlewareRef
	seen := map[MiddlewareRef]bool{}
	var expand func(refs []string, provider string)
	expand = func(refs []string, provider string) {
		for _, r := range refs {
			name, from := SplitRef(r, provider)
			ref := MiddlewareRef{Name: name, Provider: from}
			if seen[ref] {
				continue
			}
			seen[ref] = true
			if wrapped, ok := chain(ref); ok {
				expand(wrapped, from)
				continue
			}
			out = append(out, ref)
		}
	}
	expand(refs, provider)
	return out
}

// EffectiveMiddlewares returns the middlewares every request to a router
// passes, in the order Traefik applies them: those of its entry points, then
// its own. entryPoints has the expanded middlewares of each entry point the
// router listens on. One that only some of them have is left out, because
// requests on the others do not pass it.
func EffectiveMiddlewares(entryPoints [][]MiddlewareRef, own []MiddlewareRef) []MiddlewareRef {
	var out []MiddlewareRef
	if len(entryPoints) > 0 {
		for _, ref := range entryPoints[0] {
			if !slices.ContainsFunc(entryPoints[1:], func(ep []MiddlewareRef) bool { return !slices.Contains(ep, ref) }) {
				out = append(out, ref)
			}
		}
	}
	for _, ref := range own {
		if !slices.Contains(out, ref) {
			out = append(out, ref)
		}
	}
	return out
}

// SplitRef splits a reference to a router, service, middleware or TLS
// option into its name and provider: `auth@docker` is auth from docker, a
// plain name is from the provider of the declaration that references it.
func SplitRef(ref, provider string) (string, string) {
	if i := strings.LastIndexByte(ref, '@'); i > 0 {
		return ref[:i], ref[i+1:]
	}
	return ref, provider
}
