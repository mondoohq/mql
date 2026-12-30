// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"net/textproto"
	"slices"
	"strconv"
	"strings"
)

// Traefik's defaults for the settings Inventory reports.
const (
	DefaultReadTimeout     = 60
	DefaultWriteTimeout    = 0
	DefaultIdleTimeout     = 180
	DefaultLogLevel        = "ERROR"
	DefaultLogFormat       = "common"
	DefaultAccessLogFormat = "common"
	DefaultHeadersMode     = "drop"
	DefaultACMECAServer    = "https://acme-v02.api.letsencrypt.org/directory"
	DefaultACMEStorage     = "acme.json"
	DefaultACMEKeyType     = "RSA4096"
	DefaultACMEDuration    = 2160
	DefaultDockerEndpoint  = "unix:///var/run/docker.sock"
)

// Source says where Traefik's static configuration comes from. Traefik reads
// exactly one: the first of a configuration file, its command-line flags and
// its TRAEFIK_ environment variables that it finds.
type Source string

const (
	SourceFile        Source = "file"
	SourceFlags       Source = "flags"
	SourceEnvironment Source = "environment"
	// SourceDefaults is a Traefik started without any configuration.
	SourceDefaults Source = "defaults"
)

// Inventory is Traefik's static configuration with Traefik's defaults
// applied: everything it listens on, reads routing from, obtains
// certificates with and loads.
type Inventory struct {
	EntryPoints          []EntryPointConfig
	Providers            []Provider
	CertificateResolvers []CertificateResolver
	Plugins              []Plugin

	APIEnabled, APIInsecure, APIDashboard, APIDebug bool
	PingEnabled                                     bool

	LogLevel, LogFormat, LogFilePath string

	AccessLogEnabled                                         bool
	AccessLogFilePath, AccessLogFormat, AccessLogHeadersMode string
	// AccessLogHeaders are the modes of the headers that have their own, by
	// canonical header name.
	AccessLogHeaders map[string]string

	MetricsExporters []string
	TracingEnabled   bool

	CheckNewVersion, SendAnonymousUsage bool

	ServersTransportInsecureSkipVerify    bool
	ServersTransportRootCAs               []string
	TCPServersTransportInsecureSkipVerify bool
}

// EntryPointConfig is everything about one entry point, TCP or UDP.
type EntryPointConfig struct {
	Name     string
	Address  string
	Host     string
	Port     int64
	Protocol string
	// Implicit marks an entry point Traefik adds itself: `http` on :80 when
	// none is configured, `traefik` on :8080 for an insecure API, a ping or
	// Prometheus endpoint on it, or an insecure REST provider.
	Implicit  bool
	AsDefault bool

	RedirectTo, RedirectScheme string
	RedirectPermanent          bool

	TLS                         bool
	TLSCertResolver, TLSOptions string
	TLSDomains                  []string
	Middlewares                 []string

	ForwardedHeadersInsecure   bool
	ForwardedHeadersTrustedIPs []string
	ProxyProtocol              bool
	ProxyProtocolInsecure      bool
	ProxyProtocolTrustedIPs    []string

	// ReadTimeout, WriteTimeout and IdleTimeout are in seconds, 0 for none.
	ReadTimeout, WriteTimeout, IdleTimeout int64

	HTTP3        bool
	SanitizePath bool
}

// Provider is a source of routing configuration. A setting that does not
// apply to the provider's type is nil.
type Provider struct {
	// Name is the provider's type as Traefik names it (docker, file,
	// kubernetesCRD, ...), or `plugin.<name>` for a provider plugin.
	Name                      string
	Endpoints                 []string
	ExposedByDefault          *bool
	Watch                     *bool
	TLSInsecureSkipVerify     *bool
	AllowCrossNamespace       *bool
	AllowExternalNameServices *bool
	Namespaces                []string
	Constraints               string
	DefaultRule               string
	Filename, Directory       string
	// Settings are all the provider's options, see Keys.Settings.
	Settings map[string]any
}

// CertificateResolver obtains TLS certificates.
type CertificateResolver struct {
	Name string
	// Type is acme or tailscale.
	Type            string
	Email, CAServer string
	Storage         string
	KeyType         string
	// Challenge is http, tls or dns, "" when none is configured.
	Challenge           string
	ChallengeEntryPoint string
	DNSProvider         string
	// CertificatesDuration is in hours.
	CertificatesDuration int64
}

// Plugin is a plugin Traefik downloads from its catalog or, when Local,
// loads from its plugins-local directory.
type Plugin struct {
	Name, ModuleName, Version, Hash string
	Local, UseUnsafe                bool
}

func boolPtr(b bool) *bool { return &b }

// seconds reads a duration setting, a Go duration ("90s") or a number of
// seconds, in whole seconds.
func (k Keys) seconds(key string, def int64) int64 {
	v, ok := k[key]
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	if s, ok := ParseSeconds(v); ok {
		return s
	}
	return def
}

// str returns a setting, def when it is unset or empty.
func (k Keys) str(key, def string) string {
	if v := k[key]; v != "" {
		return v
	}
	return def
}

// headersMode is the mode Traefik applies for a configured one. It compares
// case-sensitively and uses def for a value it does not know, which for the
// default mode is keep: `Drop` records the headers.
func headersMode(v, def string) string {
	switch v {
	case "keep", "drop", "redact":
		return v
	}
	return def
}

// NewInventory reads the static configuration, filling in Traefik's
// defaults and the entry points Traefik adds itself. names gives the names
// of entry points, resolvers and plugins as written, see NameCase.
func NewInventory(k Keys, names NameCase) Inventory {
	inv := Inventory{
		LogLevel:        strings.ToUpper(k.str("log.level", DefaultLogLevel)),
		LogFormat:       k.str("log.format", DefaultLogFormat),
		LogFilePath:     k["log.filepath"],
		CheckNewVersion: k.Bool("global.checknewversion", true),
		// Traefik sends usage statistics only when asked to.
		SendAnonymousUsage:                    k.Bool("global.sendanonymoususage", false),
		ServersTransportInsecureSkipVerify:    k.Bool("serverstransport.insecureskipverify", false),
		ServersTransportRootCAs:               k.List("serverstransport.rootcas"),
		TCPServersTransportInsecureSkipVerify: k.Bool("tcpserverstransport.tls.insecureskipverify", false),
	}
	if k.Enabled("api") {
		inv.APIEnabled = true
		inv.APIInsecure = k.Bool("api.insecure", false)
		inv.APIDashboard = k.Bool("api.dashboard", true)
		inv.APIDebug = k.Bool("api.debug", false)
	}
	inv.PingEnabled = k.Enabled("ping")
	if k.Enabled("accesslog") {
		inv.AccessLogEnabled = true
		inv.AccessLogFilePath = k["accesslog.filepath"]
		inv.AccessLogFormat = k.str("accesslog.format", DefaultAccessLogFormat)
		inv.AccessLogHeadersMode = headersMode(k.str("accesslog.fields.headers.defaultmode", DefaultHeadersMode), "keep")
		inv.AccessLogHeaders = map[string]string{}
		for key, v := range k {
			if name, ok := strings.CutPrefix(key, "accesslog.fields.headers.names."); ok {
				inv.AccessLogHeaders[textproto.CanonicalMIMEHeaderKey(name)] = headersMode(v, inv.AccessLogHeadersMode)
			}
		}
	}
	for _, m := range []string{"prometheus", "datadog", "statsD", "influxDB2", "otlp"} {
		if k.Enabled("metrics." + strings.ToLower(m)) {
			inv.MetricsExporters = append(inv.MetricsExporters, m)
		}
	}
	inv.TracingEnabled = k.Enabled("tracing")

	inv.EntryPoints = newEntryPoints(k, names)
	inv.Providers = newProviders(k, names)
	inv.CertificateResolvers = newResolvers(k, names)
	inv.Plugins = newPlugins(k, names)
	return inv
}

// internalEntryPointNeeded reports whether Traefik adds the `traefik` entry
// point: for an insecure API, a ping or Prometheus endpoint routed to it
// automatically, or an insecure REST provider.
func internalEntryPointNeeded(k Keys) bool {
	if k.Enabled("api") && k.Bool("api.insecure", false) {
		return true
	}
	for _, p := range []string{"ping", "metrics.prometheus"} {
		if !k.Enabled(p) || k.Bool(p+".manualrouting", false) {
			continue
		}
		if ep := k[p+".entrypoint"]; ep == "" || ep == InternalEntryPoint {
			return true
		}
	}
	return k.Enabled("providers.rest") && k.Bool("providers.rest.insecure", false)
}

func newEntryPoints(k Keys, names NameCase) []EntryPointConfig {
	var eps []EntryPointConfig
	configured := k.Names("entrypoints")
	for _, name := range configured {
		ep := newEntryPoint(k, "entrypoints."+name, names.Name("entrypoints", name))
		if name == InternalEntryPoint && ep.Address == "" {
			ep.Address = ":8080"
			ep.Host, ep.Port, ep.Protocol = splitAddress(ep.Address)
		}
		eps = append(eps, ep)
	}
	if len(configured) == 0 {
		ep := newEntryPoint(Keys{"x.address": ":80"}, "x", "http")
		ep.Implicit = true
		eps = append(eps, ep)
	}
	if internalEntryPointNeeded(k) && !slices.Contains(configured, InternalEntryPoint) {
		ep := newEntryPoint(Keys{"x.address": ":8080"}, "x", InternalEntryPoint)
		ep.Implicit = true
		eps = append(eps, ep)
	}
	slices.SortFunc(eps, func(a, b EntryPointConfig) int { return strings.Compare(a.Name, b.Name) })
	return eps
}

func newEntryPoint(k Keys, p, name string) EntryPointConfig {
	ep := EntryPointConfig{
		Name:         name,
		Address:      k[p+".address"],
		AsDefault:    k.Bool(p+".asdefault", false),
		ReadTimeout:  k.seconds(p+".transport.respondingtimeouts.readtimeout", DefaultReadTimeout),
		WriteTimeout: k.seconds(p+".transport.respondingtimeouts.writetimeout", DefaultWriteTimeout),
		IdleTimeout:  k.seconds(p+".transport.respondingtimeouts.idletimeout", DefaultIdleTimeout),
		HTTP3:        k.Enabled(p + ".http3"),
		SanitizePath: k.Bool(p+".http.sanitizepath", true),
		Middlewares:  k.List(p + ".http.middlewares"),
	}
	ep.Host, ep.Port, ep.Protocol = splitAddress(ep.Address)
	if k.Enabled(p + ".forwardedheaders") {
		ep.ForwardedHeadersInsecure = k.Bool(p+".forwardedheaders.insecure", false)
		ep.ForwardedHeadersTrustedIPs = k.List(p + ".forwardedheaders.trustedips")
	}
	if k.Enabled(p + ".proxyprotocol") {
		ep.ProxyProtocol = true
		ep.ProxyProtocolInsecure = k.Bool(p+".proxyprotocol.insecure", false)
		ep.ProxyProtocolTrustedIPs = k.List(p + ".proxyprotocol.trustedips")
	}
	r := p + ".http.redirections.entrypoint"
	if k.Enabled(r) {
		ep.RedirectTo = k[r+".to"]
		ep.RedirectScheme = k.str(r+".scheme", "https")
		ep.RedirectPermanent = k.Bool(r+".permanent", true)
	}
	if t := p + ".http.tls"; k.Enabled(t) {
		ep.TLS = true
		ep.TLSCertResolver = k[t+".certresolver"]
		ep.TLSOptions = k[t+".options"]
		ep.TLSDomains = k.domains(t + ".domains")
	}
	return ep
}

// splitAddress splits an entry point address, `[host]:port[/tcp|/udp]`,
// into host, port (0 when it has none) and protocol.
func splitAddress(addr string) (string, int64, string) {
	protocol := "tcp"
	s := strings.TrimSpace(addr)
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		if strings.EqualFold(s[i+1:], "udp") {
			protocol = "udp"
		}
		s = s[:i]
	}
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", 0, protocol
	}
	port, err := strconv.ParseInt(s[i+1:], 10, 64)
	if err != nil || port < 0 || port > 65535 {
		port = 0
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s[:i], "["), "]")
	return host, port, protocol
}

// domains flattens a list of {main, sans} domains into names.
func (k Keys) domains(key string) []string {
	var out []string
	for i := 0; ; i++ {
		p := key + "[" + strconv.Itoa(i) + "]"
		if !k.Has(p) {
			return out
		}
		if m := k[p+".main"]; m != "" {
			out = append(out, m)
		}
		out = append(out, k.List(p+".sans")...)
	}
}

// ProviderTypes are the providers of Traefik's static configuration, as
// Traefik names them.
var ProviderTypes = []string{
	"docker", "swarm", "file", "kubernetesIngress", "kubernetesIngressNGINX",
	"kubernetesCRD", "kubernetesGateway", "knative", "rest", "consulCatalog",
	"nomad", "ecs", "consul", "etcd", "zooKeeper", "redis", "http",
}

// exposedByDefault are the providers that route every container or service
// unless told otherwise.
var exposedByDefault = map[string]bool{
	"docker": true, "swarm": true, "consulCatalog": true, "nomad": true, "ecs": true,
}

func newProviders(k Keys, names NameCase) []Provider {
	var out []Provider
	for _, name := range ProviderTypes {
		p := "providers." + strings.ToLower(name)
		if !k.Enabled(p) {
			continue
		}
		pr := Provider{Name: name, Settings: k.Settings(p, names)}
		if exposedByDefault[name] {
			pr.ExposedByDefault = boolPtr(k.Bool(p+".exposedbydefault", true))
			pr.Constraints = k[p+".constraints"]
			pr.DefaultRule = k[p+".defaultrule"]
		}
		switch name {
		case "docker", "swarm":
			pr.Watch = boolPtr(k.Bool(p+".watch", true))
			pr.Endpoints = []string{k.str(p+".endpoint", DefaultDockerEndpoint)}
			pr.TLSInsecureSkipVerify = boolPtr(k.Bool(p+".tls.insecureskipverify", false))
		case "file":
			pr.Watch = boolPtr(k.Bool(p+".watch", true))
			pr.Filename = k[p+".filename"]
			pr.Directory = k[p+".directory"]
		case "kubernetesIngress", "kubernetesIngressNGINX", "kubernetesCRD", "kubernetesGateway", "knative":
			if v := k[p+".endpoint"]; v != "" {
				pr.Endpoints = []string{v}
			}
			pr.Namespaces = k.List(p + ".namespaces")
			switch name {
			case "kubernetesCRD":
				pr.AllowCrossNamespace = boolPtr(k.Bool(p+".allowcrossnamespace", false))
				pr.AllowExternalNameServices = boolPtr(k.Bool(p+".allowexternalnameservices", false))
			case "kubernetesIngress":
				pr.AllowExternalNameServices = boolPtr(k.Bool(p+".allowexternalnameservices", false))
			case "kubernetesIngressNGINX":
				// Traefik 3.6 and earlier do not have this option, so it
				// has no value to report when it is not configured.
				if o := p + ".allowcrossnamespaceresources"; k.Has(o) {
					pr.AllowCrossNamespace = boolPtr(k.Bool(o, false))
				}
				pr.AllowExternalNameServices = boolPtr(!k.Bool(p+".disablesvcexternalname", false))
			}
		case "consulCatalog", "nomad":
			if v := k[p+".endpoint.address"]; v != "" {
				pr.Endpoints = []string{v}
			}
			pr.Watch = boolPtr(k.Bool(p+".watch", false))
			pr.TLSInsecureSkipVerify = boolPtr(k.Bool(p+".endpoint.tls.insecureskipverify", false))
		case "consul", "etcd", "zooKeeper", "redis":
			pr.Endpoints = k.List(p + ".endpoints")
			pr.TLSInsecureSkipVerify = boolPtr(k.Bool(p+".tls.insecureskipverify", false))
		case "http":
			if v := k[p+".endpoint"]; v != "" {
				pr.Endpoints = []string{v}
			}
			pr.TLSInsecureSkipVerify = boolPtr(k.Bool(p+".tls.insecureskipverify", false))
		}
		for i, e := range pr.Endpoints {
			pr.Endpoints[i] = RedactURL(e)
		}
		out = append(out, pr)
	}
	for _, name := range k.Names("providers.plugin") {
		out = append(out, Provider{
			Name:     "plugin." + names.Name("providers.plugin", name),
			Settings: k.Settings("providers.plugin."+name, names),
		})
	}
	return out
}

func newResolvers(k Keys, names NameCase) []CertificateResolver {
	var out []CertificateResolver
	for _, name := range k.Names("certificatesresolvers") {
		p := "certificatesresolvers." + name
		r := CertificateResolver{Name: names.Name("certificatesresolvers", name)}
		switch {
		case k.Enabled(p + ".acme"):
			a := p + ".acme"
			r.Type = "acme"
			r.Email = k[a+".email"]
			r.CAServer = k.str(a+".caserver", DefaultACMECAServer)
			r.Storage = k.str(a+".storage", DefaultACMEStorage)
			r.KeyType = k.str(a+".keytype", DefaultACMEKeyType)
			r.CertificatesDuration = DefaultACMEDuration
			if d, err := strconv.ParseInt(k[a+".certificatesduration"], 10, 64); err == nil && d > 0 {
				r.CertificatesDuration = d
			}
			switch {
			case k.Enabled(a + ".dnschallenge"):
				r.Challenge = "dns"
				r.DNSProvider = k[a+".dnschallenge.provider"]
			case k.Enabled(a + ".httpchallenge"):
				r.Challenge = "http"
				r.ChallengeEntryPoint = k[a+".httpchallenge.entrypoint"]
			case k.Enabled(a + ".tlschallenge"):
				r.Challenge = "tls"
			}
		case k.Enabled(p + ".tailscale"):
			r.Type = "tailscale"
		}
		out = append(out, r)
	}
	return out
}

func newPlugins(k Keys, names NameCase) []Plugin {
	var out []Plugin
	for _, local := range []bool{false, true} {
		section := "experimental.plugins"
		if local {
			section = "experimental.localplugins"
		}
		for _, name := range k.Names(section) {
			p := section + "." + name
			pl := Plugin{
				Name:       names.Name(section, name),
				ModuleName: k[p+".modulename"],
				Local:      local,
				UseUnsafe:  k.Bool(p+".settings.useunsafe", false),
			}
			if !local {
				pl.Version = k[p+".version"]
				pl.Hash = k[p+".hash"]
			}
			out = append(out, pl)
		}
	}
	return out
}

// DefaultEntryPointsFor returns the entry points a router that names none
// is attached to. For HTTP and TCP routers those are the TCP entry points
// marked asDefault, or every TCP entry point when none is, never the
// internal `traefik` one; for UDP routers every UDP entry point.
func (inv Inventory) DefaultEntryPointsFor(protocol string) []string {
	var out []string
	if protocol == "udp" {
		for _, ep := range inv.EntryPoints {
			if ep.Protocol == "udp" {
				out = append(out, ep.Name)
			}
		}
		return out
	}
	marked := slices.ContainsFunc(inv.EntryPoints, func(ep EntryPointConfig) bool { return ep.AsDefault })
	for _, ep := range inv.EntryPoints {
		if marked && !ep.AsDefault {
			continue
		}
		if ep.Protocol == "udp" || ep.Name == InternalEntryPoint {
			continue
		}
		out = append(out, ep.Name)
	}
	return out
}
