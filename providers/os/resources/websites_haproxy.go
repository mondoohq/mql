// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"bytes"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/haproxy"
)

// haproxyPidFiles are where haproxy records its pid when the systemd units of
// Debian and Red Hat start it.
var haproxyPidFiles = []string{"/run/haproxy.pid", "/var/run/haproxy.pid"}

// haproxyInstalled reports whether HAProxy is on the host: its configuration
// at the platform's default location, its binary at a well-known path, or a
// pid file naming a running haproxy.
func haproxyInstalled(afs *afero.Afero, conn shared.Connection) bool {
	paths := append([]string{haproxyConfPath(conn)}, haproxyVersionBinaries...)
	return anyPathExists(afs, append(paths, haproxyPidFiles...))
}

// haproxySiteProxy is what websites reads from one HTTP frontend or listen
// section.
type haproxySiteProxy struct {
	file      string
	endpoints []haproxySiteEndpoint
	// routes are the host names the section's use_backend rules route, in
	// rule order, with the backend each one's requests for `/` go to.
	routes []haproxySiteRoute
	// defaultTarget is the backend for a name no route claims: the backend
	// of an unconditional use_backend, the default_backend, or a listen
	// section's own servers. Empty when the section has none.
	defaultTarget string
}

// haproxySiteRoute is one host name a frontend routes.
type haproxySiteRoute struct {
	name   string
	target string
}

// haproxySiteEndpoint is one listener of a frontend.
type haproxySiteEndpoint struct {
	address string
	port    int64
	tls     bool
	// certs are the certificates of the first bind line that opens the
	// listener with TLS. Nil without TLS.
	certs *haproxyListenerCerts
}

func haproxyWebsites(runtime *plugin.Runtime) ([]websiteEntry, error) {
	o, err := NewResource(runtime, "haproxy.config", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	conf := o.(*mqlHaproxyConfig)

	// An installed haproxy without a configuration serves nothing.
	file := conf.GetFile()
	if file.Error != nil {
		return nil, file.Error
	}
	if file.Data == nil {
		return nil, nil
	}
	exists := file.Data.GetExists()
	if exists.Error != nil {
		return nil, exists.Error
	}
	if !exists.Data {
		return nil, nil
	}
	if err := conf.parse(file.Data); err != nil {
		return nil, err
	}

	conn := runtime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}
	proxies := haproxySiteProxies(conf.cfg, conf.launchDir, afs.ReadFile)
	// The certificates are read when a site's certificates are asked for,
	// from the connection's filesystem.
	for i := range proxies {
		for _, ep := range proxies[i].endpoints {
			if ep.certs != nil {
				ep.certs.runtime = runtime
				ep.certs.afs = afs
			}
		}
	}
	return haproxyWebsiteEntries(proxies), nil
}

// haproxyWebsiteEntries turns HAProxy's HTTP frontends and listen sections,
// in configuration order, into one entry per routed host name on each
// listener, and one unnamed entry per listener for the requests no route
// claims. The unnamed entry is the default site; a frontend that routes
// names and has no default backend answers other names with an error, so it
// has none.
func haproxyWebsiteEntries(proxies []haproxySiteProxy) []websiteEntry {
	var entries []websiteEntry
	for _, p := range proxies {
		for _, ep := range p.endpoints {
			add := func(name, target string, isDefault bool) {
				e := websiteEntry{
					name:        name,
					address:     ep.address,
					port:        ep.port,
					tls:         ep.tls,
					source:      "haproxy",
					file:        p.file,
					proxyTarget: target,
					isDefault:   isDefault,
				}
				if ep.tls && ep.certs != nil {
					certs := ep.certs
					e.certs = func() ([]any, error) { return certs.forName(name) }
				}
				entries = append(entries, e)
			}
			for _, r := range p.routes {
				add(r.name, r.target, false)
			}
			if p.defaultTarget != "" || len(p.routes) == 0 {
				add("", p.defaultTarget, true)
			}
		}
	}
	return entries
}

// haproxySiteProxies reads the HTTP frontends and listen sections of a
// configuration. A section counts as HTTP by its own mode or, without one, by
// the mode of the defaults section it inherits from; haproxy's own default is
// tcp. A disabled section serves nothing and is left out. readFile reads the
// pattern and map files ACLs and use_backend rules name. startDir is the
// directory haproxy started in, "" when not known.
func haproxySiteProxies(cfg *haproxy.Config, startDir string, readFile func(string) ([]byte, error)) []haproxySiteProxy {
	if cfg == nil {
		return nil
	}
	crtBase := ""
	for _, sec := range cfg.Sections {
		if sec.Type == "global" {
			// haproxy refuses a second crt-base; the first is in effect.
			if v := haproxy.FindFirst(sec.Directives, "crt-base"); v != "" && crtBase == "" {
				crtBase = v
			}
		}
	}

	var proxies []haproxySiteProxy
	var defaults []haproxy.Section
	for _, sec := range cfg.Sections {
		switch sec.Type {
		case "defaults":
			defaults = append(defaults, sec)
			continue
		case "frontend", "listen":
		default:
			continue
		}
		if hasFlag(sec.Directives, "disabled") {
			continue
		}
		setting := func(name string) string {
			if v := haproxy.FindLast(sec.Directives, name); v != "" {
				return v
			}
			return haproxyDefaultsSetting(defaults, sec.Inherits, name)
		}
		if mode := setting("mode"); mode != "http" {
			continue
		}

		p := haproxySiteProxy{file: sec.File}
		for _, d := range sec.Directives {
			if d.Name != "bind" {
				continue
			}
			for _, ep := range haproxyBindEndpoints(d.Args, crtBase, haproxyLineDir(startDir, d.Dir)) {
				i := slices.IndexFunc(p.endpoints, func(e haproxySiteEndpoint) bool {
					return e.address == ep.address && e.port == ep.port
				})
				if i < 0 {
					p.endpoints = append(p.endpoints, ep)
					continue
				}
				if !p.endpoints[i].tls && ep.tls {
					p.endpoints[i].tls = true
					p.endpoints[i].certs = ep.certs
				}
			}
		}

		fallback := setting("default_backend")
		if fallback == "" && sec.Type == "listen" && hasFlag(sec.Directives, "server") {
			fallback = sec.Name
		}
		p.routes, p.defaultTarget = haproxyRoutes(sec.Directives, fallback, readFile)
		proxies = append(proxies, p)
	}
	return proxies
}

// haproxyDefaultsSetting returns a setting a proxy inherits: from the
// defaults section named by its `from`, or else from the last defaults
// section declared before it, following each defaults section's own `from`.
func haproxyDefaultsSetting(defaults []haproxy.Section, from, name string) string {
	find := func(n string) (haproxy.Section, bool) {
		for i := len(defaults) - 1; i >= 0; i-- {
			if defaults[i].Name == n {
				return defaults[i], true
			}
		}
		return haproxy.Section{}, false
	}
	var d haproxy.Section
	switch {
	case from != "":
		var ok bool
		if d, ok = find(from); !ok {
			return ""
		}
	case len(defaults) > 0:
		d = defaults[len(defaults)-1]
	default:
		return ""
	}
	// A chain of `from` is at most as long as the list; the bound stops a
	// cycle, which haproxy rejects.
	for range defaults {
		if v := haproxy.FindLast(d.Directives, name); v != "" {
			return v
		}
		if d.Inherits == "" {
			return ""
		}
		var ok bool
		if d, ok = find(d.Inherits); !ok {
			return ""
		}
	}
	return ""
}

// haproxyBindEndpoints reads one bind line, `bind <addr>[,<addr>...]
// [param*]`, into the TCP listeners it opens: an address of the list on each
// port it names, a range opening each port of it. A QUIC address (quic4@,
// quic6@) is HTTP/3, always over TLS. Unix sockets, inherited file
// descriptors and plain UDP are left out: nothing reaches them as a website.
func haproxyBindEndpoints(args []string, crtBase, dir string) []haproxySiteEndpoint {
	if len(args) == 0 {
		return nil
	}
	params := args[1:]
	tls := slices.Contains(params, "ssl")
	var certs *haproxyListenerCerts
	if specs := haproxyBindCertSpecs(params, crtBase, dir); len(specs) > 0 {
		certs = &haproxyListenerCerts{specs: specs, crtBase: crtBase, dir: dir}
	}

	var eps []haproxySiteEndpoint
	for _, a := range strings.Split(args[0], ",") {
		address, ports, quic, ok := parseHaproxyBindAddress(a)
		if !ok {
			continue
		}
		for _, port := range ports {
			ep := haproxySiteEndpoint{address: address, port: port, tls: tls || quic}
			if ep.tls {
				ep.certs = certs
			}
			eps = append(eps, ep)
		}
	}
	return eps
}

// parseHaproxyBindAddress reads one address of a bind line: `[<host>]:<port>`
// or `[<host>]:<start>-<end>`, an IPv6 host optionally in brackets, behind an
// optional family prefix such as ipv4@ or quic4@.
func parseHaproxyBindAddress(s string) (address string, ports []int64, quic bool, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "unix:") {
		return "", nil, false, false
	}
	if family, rest, found := strings.Cut(s, "@"); found {
		switch family {
		case "ipv4", "ipv6", "tcp", "tcp4", "tcp6":
		case "quic4", "quic6":
			quic = true
		default:
			// unix@, abns@, fd@, sockpair@, udp@ and the like.
			return "", nil, false, false
		}
		s = rest
	}

	host, portSpec := "", ""
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return "", nil, false, false
		}
		host = s[1:end]
		p, found := strings.CutPrefix(s[end+1:], ":")
		if !found {
			return "", nil, false, false
		}
		portSpec = p
	default:
		i := strings.LastIndex(s, ":")
		if i < 0 {
			return "", nil, false, false
		}
		host, portSpec = s[:i], s[i+1:]
	}

	start, end := portSpec, portSpec
	if a, b, found := strings.Cut(portSpec, "-"); found {
		start, end = a, b
	}
	first, err1 := strconv.ParseInt(start, 10, 64)
	last, err2 := strconv.ParseInt(end, 10, 64)
	if err1 != nil || err2 != nil || first <= 0 || last > 65535 || first > last {
		return "", nil, false, false
	}
	for p := first; p <= last; p++ {
		ports = append(ports, p)
	}
	return websiteAddress(host), ports, quic, true
}

// haproxyRoutes reads a section's use_backend rules, in order, into the host
// names they route and the backend each name's requests for `/` go to, and
// the backend for the names no rule claims.
//
// A rule routes a name when its condition requires the Host header or the TLS
// server name to match it, from a named ACL or an anonymous `{ ... }` one,
// and `||` separates alternatives. A rule whose condition also tests
// something else, a path for example, still names the site, but does not say
// where `/` goes; the name then takes its backend from a later rule on the
// host alone, or from the default. A rule matching on anything else names no
// site. An unconditional rule takes every request that reaches it, so it is
// the default and the rules after it never apply. A dynamic backend looked up
// in a map keyed by host (`%[req.hdr(host),lower,map(<file>)]`) routes each
// key of the map to its value.
func haproxyRoutes(dirs []haproxy.Directive, fallback string, readFile func(string) ([]byte, error)) ([]haproxySiteRoute, string) {
	acls := map[string][]haproxy.ACL{}
	for _, a := range haproxy.ParseACLs(dirs) {
		acls[a.Name] = append(acls[a.Name], a)
	}

	var routes []haproxySiteRoute
	decided := map[string]bool{}
	seen := map[string]int{}
	route := func(name, target string, hostOnly bool) {
		i, ok := seen[name]
		if !ok {
			i = len(routes)
			seen[name] = i
			routes = append(routes, haproxySiteRoute{name: name})
		}
		if hostOnly && !decided[name] {
			routes[i].target = target
			decided[name] = true
		}
	}

	target := ""
	for _, d := range dirs {
		if d.Name != "use_backend" || len(d.Args) == 0 {
			continue
		}
		backend, cond := d.Args[0], d.Args[1:]
		if mapped, ok := haproxyMapRoutes(backend, readFile); ok {
			for _, r := range mapped.routes {
				route(r.name, r.target, true)
			}
			if len(cond) == 0 && mapped.fallback != "" {
				target = mapped.fallback
				break
			}
			continue
		}
		if len(cond) == 0 {
			target = backend
			break
		}
		for _, h := range haproxyConditionHosts(cond, acls, readFile) {
			route(h.name, backend, h.hostOnly)
		}
	}
	if target == "" {
		target = fallback
	}
	for i := range routes {
		if !decided[routes[i].name] {
			routes[i].target = target
		}
	}
	return routes, target
}

// haproxyConditionHost is a host name a rule's condition matches.
type haproxyConditionHost struct {
	name string
	// hostOnly is whether the alternative that names it tests nothing but
	// the host.
	hostOnly bool
}

// haproxyConditionHosts reads an `if <cond>` into the host names it matches.
// An `unless` condition names no site.
func haproxyConditionHosts(cond []string, acls map[string][]haproxy.ACL, readFile func(string) ([]byte, error)) []haproxyConditionHost {
	if len(cond) == 0 || cond[0] != "if" {
		return nil
	}

	type term struct {
		names   []string
		isHost  bool
		negated bool
	}
	var groups [][]term
	var group []term
	negated := false
	for i := 1; i < len(cond); i++ {
		t := cond[i]
		switch t {
		case "||", "or":
			groups = append(groups, group)
			group, negated = nil, false
			continue
		case "!":
			negated = true
			continue
		case "{":
			end := slices.Index(cond[i+1:], "}")
			if end < 0 {
				return nil
			}
			anon := cond[i+1 : i+1+end]
			i += end + 1
			tm := term{negated: negated}
			if len(anon) > 0 {
				tm.names, tm.isHost = haproxyACLHosts(anon[0], anon[1:], readFile)
			}
			group = append(group, tm)
		default:
			tm := term{negated: negated}
			if name, found := strings.CutPrefix(t, "!"); found {
				t, tm.negated = name, true
			}
			defs := acls[t]
			tm.isHost = len(defs) > 0
			for _, def := range defs {
				names, isHost := haproxyACLHosts(def.Criterion, def.Args, readFile)
				if !isHost {
					tm.isHost = false
					break
				}
				tm.names = appendUnique(tm.names, names...)
			}
			group = append(group, tm)
		}
		negated = false
	}
	groups = append(groups, group)

	var hosts []haproxyConditionHost
	for _, g := range groups {
		var names []string
		hostOnly := len(g) > 0
		for _, tm := range g {
			if !tm.isHost || tm.negated {
				hostOnly = false
				continue
			}
			if names == nil {
				names = tm.names
			}
		}
		for _, n := range names {
			hosts = append(hosts, haproxyConditionHost{name: n, hostOnly: hostOnly})
		}
	}
	return hosts
}

// haproxyACLHosts reads an ACL, `<criterion> [flags] [patterns]`, and
// reports whether it matches on the requested host, the Host header or the
// TLS server name, and if so, the site names it matches. The match method
// comes from the criterion (hdr_end matches the end) or from `-m`, and the
// patterns from the arguments and from the files `-f` names. A criterion on
// anything else, or one that transforms the host in a way the patterns cannot
// be read back through, matches no name.
func haproxyACLHosts(criterion string, args []string, readFile func(string) ([]byte, error)) ([]string, bool) {
	method, ok := haproxyHostFetch(criterion)
	if !ok {
		return nil, false
	}

	var patterns []string
	i := 0
flags:
	for i < len(args) {
		switch args[i] {
		case "-i", "-n", "-M":
			i++
		case "-m", "-u":
			if i+1 >= len(args) {
				return nil, false
			}
			if args[i] == "-m" {
				method = args[i+1]
			}
			i += 2
		case "-f":
			if i+1 >= len(args) {
				return nil, false
			}
			patterns = append(patterns, haproxyPatternFile(args[i+1], readFile)...)
			i += 2
		case "--":
			i++
			break flags
		default:
			break flags
		}
	}
	patterns = append(patterns, args[i:]...)

	if _, ok := haproxyPatternNames(method, ""); !ok {
		return nil, false
	}
	var names []string
	for _, p := range patterns {
		n, _ := haproxyPatternNames(method, p)
		names = appendUnique(names, n...)
	}
	return names, true
}

// haproxyHostFetch reports whether a sample expression, a fetch followed by
// converters, reads the requested host, and the match method the fetch's name
// sets. The host is the Host header (hdr, req.hdr, req.fhdr, and hdr_beg,
// hdr_dom, hdr_end, hdr_reg, hdr_sub on it) or the TLS server name
// (ssl_fc_sni, req.ssl_sni and their suffixed forms). Converters that only
// change case or strip the port keep it the host.
func haproxyHostFetch(expr string) (string, bool) {
	parts := haproxySplitExpr(expr)
	fetch := parts[0]
	name, fetchArgs, _ := strings.Cut(fetch, "(")
	fetchArgs = strings.TrimSuffix(fetchArgs, ")")

	method := "str"
	base := name
	for _, suffix := range []string{"beg", "dom", "end", "reg", "sub", "str"} {
		if b, found := strings.CutSuffix(name, "_"+suffix); found {
			base, method = b, suffix
			break
		}
	}
	switch base {
	case "hdr", "req.hdr", "req.fhdr":
		header, _, _ := strings.Cut(fetchArgs, ",")
		if !strings.EqualFold(strings.TrimSpace(header), "host") {
			return "", false
		}
	case "ssl_fc_sni", "req.ssl_sni", "req_ssl_sni":
	default:
		return "", false
	}

	for _, conv := range parts[1:] {
		switch strings.ReplaceAll(conv, " ", "") {
		case "lower", "upper", "host_only", "field(1,:)", "word(1,:)":
		default:
			return "", false
		}
	}
	return method, true
}

// haproxySplitExpr splits a sample expression at the commas between its
// fetch and converters, leaving the commas inside their arguments.
func haproxySplitExpr(expr string) []string {
	var parts []string
	depth, start := 0, 0
	for i, r := range expr {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, expr[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, expr[start:])
}

// haproxyPatternNames turns one pattern into the names it matches, written
// the way websites writes names: a domain match (`-m dom`) covers the name
// and its subdomains, an end match a wildcard on the front, a beginning match
// one on the back, a regular expression `~` and the expression. A port on an
// exact Host header is left out. It reports false for a match method that
// does not compare names, such as `-m found`.
func haproxyPatternNames(method, pattern string) ([]string, bool) {
	switch method {
	case "str":
		return []string{haproxyHostName(pattern)}, true
	case "dom":
		n := websiteName(pattern)
		return []string{n, "*." + n}, true
	case "end":
		return []string{"*" + websiteName(pattern)}, true
	case "beg":
		// Not websiteName: the trailing dot of `www.` is part of the prefix.
		return []string{strings.ToLower(strings.TrimSpace(pattern)) + "*"}, true
	case "sub":
		return []string{"*" + strings.ToLower(strings.TrimSpace(pattern)) + "*"}, true
	case "reg":
		return []string{"~" + pattern}, true
	}
	return nil, false
}

// haproxyHostName is a Host header value without its port.
func haproxyHostName(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		if end := strings.Index(s, "]"); end > 0 {
			return websiteName(s[1:end])
		}
	}
	if host, port, found := strings.Cut(s, ":"); found {
		if _, err := strconv.Atoi(port); err == nil {
			s = host
		}
	}
	return websiteName(s)
}

// haproxyPatternFile reads an ACL pattern file: one pattern per line, blank
// lines and lines starting with `#` skipped. A file that cannot be read adds
// no pattern.
func haproxyPatternFile(file string, readFile func(string) ([]byte, error)) []string {
	data, err := readFile(haproxyAbsPath(file))
	if err != nil {
		return nil
	}
	var patterns []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, line)
	}
	return patterns
}

// haproxyAbsPath makes a path from the configuration absolute against /, the
// working directory haproxy is started in.
func haproxyAbsPath(p string) string {
	if path.IsAbs(p) {
		return p
	}
	return path.Join("/", p)
}

// haproxyMapped is what a use_backend that looks its backend up in a map
// routes.
type haproxyMapped struct {
	routes []haproxySiteRoute
	// fallback is the map lookup's default, the backend of a host the map
	// does not hold.
	fallback string
}

// haproxyMapRoutes reads a dynamic backend name, `%[<fetch>,...,map(<file>[,
// <default>])]`, that looks the requested host up in a map. Each line of the
// map file is `<key> <backend>`; map_dom, map_end, map_beg and map_reg match
// the key the way the matching ACL methods do. It reports false for any other
// backend name.
func haproxyMapRoutes(backend string, readFile func(string) ([]byte, error)) (haproxyMapped, bool) {
	expr, found := strings.CutPrefix(backend, "%[")
	if !found {
		return haproxyMapped{}, false
	}
	expr, found = strings.CutSuffix(expr, "]")
	if !found {
		return haproxyMapped{}, false
	}
	parts := haproxySplitExpr(expr)
	last := parts[len(parts)-1]
	name, mapArgs, found := strings.Cut(last, "(")
	if !found || len(parts) < 2 {
		return haproxyMapped{}, false
	}
	method := "str"
	switch {
	case name == "map":
	case strings.HasPrefix(name, "map_"):
		method, _, _ = strings.Cut(strings.TrimPrefix(name, "map_"), "_")
	default:
		return haproxyMapped{}, false
	}
	if _, ok := haproxyHostFetch(strings.Join(parts[:len(parts)-1], ",")); !ok {
		return haproxyMapped{}, false
	}
	file, fallback, _ := strings.Cut(strings.TrimSuffix(mapArgs, ")"), ",")

	res := haproxyMapped{fallback: strings.TrimSpace(fallback)}
	data, err := readFile(haproxyAbsPath(strings.TrimSpace(file)))
	if err != nil {
		return res, true
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		names, ok := haproxyPatternNames(method, fields[0])
		if !ok {
			continue
		}
		for _, n := range names {
			res.routes = append(res.routes, haproxySiteRoute{name: n, target: fields[1]})
		}
	}
	return res, true
}

// appendUnique appends each of values not already in list.
func appendUnique(list []string, values ...string) []string {
	for _, v := range values {
		if !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	return list
}

// Certificates

// haproxyCertSpec is one certificate argument of a bind line.
type haproxyCertSpec struct {
	path string
	// list is set for crt-list, a file listing certificates with the names
	// each is presented for.
	list bool
	// isDefault is set for default-crt, the certificate for a client whose
	// server name no certificate matches.
	isDefault bool
}

// haproxyBindCertSpecs reads the crt, crt-list and default-crt arguments of a
// bind line, in order, each relative path resolved against crt-base, then
// dir. A reference to a crt-store entry (`@store/name`) is left out.
func haproxyBindCertSpecs(params []string, crtBase, dir string) []haproxyCertSpec {
	var specs []haproxyCertSpec
	for i := 0; i+1 < len(params); i++ {
		spec := haproxyCertSpec{}
		switch params[i] {
		case "crt":
		case "crt-list":
			spec.list = true
		case "default-crt":
			spec.isDefault = true
		default:
			continue
		}
		i++
		if strings.HasPrefix(params[i], "@") {
			continue
		}
		spec.path = haproxyCertPath(params[i], crtBase, dir)
		specs = append(specs, spec)
	}
	return specs
}

// haproxyCertPath resolves a certificate path the way haproxy does: a
// relative one is prefixed with base (crt-base or ca-base) when the global
// section sets it, and what is still relative opens in dir, the directory
// haproxy is in when it reads the line (see haproxyLineDir). An empty dir
// leaves it relative.
func haproxyCertPath(p, base, dir string) string {
	if path.IsAbs(p) {
		return p
	}
	if base != "" {
		p = path.Join(base, p)
	}
	if dir == "" || path.IsAbs(p) {
		return p
	}
	return path.Join(dir, p)
}

// haproxyCrtListEntry is one line of a crt-list file.
type haproxyCrtListEntry struct {
	path     string
	names    []string
	excluded []string
}

// parseHaproxyCrtList reads a crt-list file: one `<crtfile> [[<sslbindconf>
// ...]] [[!]<snifilter> ...]` per line, blank lines and `#` comments
// skipped. The filters are the server names the certificate is presented
// for, a `!` one a name it is not presented for. Certificate paths resolve
// like those of the bind line that names the list.
func parseHaproxyCrtList(content []byte, crtBase, dir string) []haproxyCrtListEntry {
	var entries []haproxyCrtListEntry
	sc := bufio.NewScanner(bytes.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		e := haproxyCrtListEntry{path: haproxyCertPath(fields[0], crtBase, dir)}
		rest := fields[1:]
		if len(rest) > 0 && strings.HasPrefix(rest[0], "[") {
			end := slices.IndexFunc(rest, func(f string) bool { return strings.HasSuffix(f, "]") })
			if end < 0 {
				end = len(rest) - 1
			}
			rest = rest[end+1:]
		}
		for _, f := range rest {
			if n, found := strings.CutPrefix(f, "!"); found {
				e.excluded = append(e.excluded, websiteName(n))
				continue
			}
			e.names = append(e.names, websiteName(f))
		}
		entries = append(entries, e)
	}
	return entries
}

// haproxyCertDirFile reports whether haproxy loads a file of a certificate
// directory as a certificate. It skips the files that sit beside a
// certificate to complete it.
func haproxyCertDirFile(name string) bool {
	for _, ext := range []string{".key", ".issuer", ".ocsp", ".sctl"} {
		if strings.HasSuffix(name, ext) {
			return false
		}
	}
	return true
}

// haproxyListenerCerts are the certificates of one bind line, read once, on
// first use, for every site on its listeners.
type haproxyListenerCerts struct {
	specs   []haproxyCertSpec
	crtBase string
	dir     string
	runtime *plugin.Runtime
	afs     *afero.Afero

	once       sync.Once
	certs      []siteCertificate
	defaultIdx int
	err        error
}

// forName returns the certificates the listener presents for a site name.
func (l *haproxyListenerCerts) forName(name string) ([]any, error) {
	l.once.Do(l.load)
	if l.err != nil {
		return nil, l.err
	}
	return siteCertificatesFor(name, l.certs, l.defaultIdx), nil
}

// load reads the certificates in the order haproxy loads them: each crt
// file, each file of a crt directory in name order, each line of a crt-list.
// The first one is the default unless default-crt names another.
func (l *haproxyListenerCerts) load() {
	l.defaultIdx = -1
	for _, spec := range l.specs {
		start := len(l.certs)
		if l.err = l.loadSpec(spec); l.err != nil {
			return
		}
		if spec.isDefault && l.defaultIdx < 0 && len(l.certs) > start {
			l.defaultIdx = start
		}
	}
	if l.defaultIdx < 0 && len(l.certs) > 0 {
		l.defaultIdx = 0
	}
}

// loadSpec reads the certificates of one crt, crt-list or default-crt
// argument. A path that does not exist adds none.
func (l *haproxyListenerCerts) loadSpec(spec haproxyCertSpec) error {
	add := func(p string, names, excluded []string) error {
		c, ok, err := readSiteCertificate(l.runtime, p, names, excluded)
		if ok {
			l.certs = append(l.certs, c)
		}
		return err
	}

	if spec.list {
		data, err := l.afs.ReadFile(spec.path)
		if err != nil {
			return certificateReadError(err)
		}
		for _, e := range parseHaproxyCrtList(data, l.crtBase, l.dir) {
			if err := add(e.path, e.names, e.excluded); err != nil {
				return err
			}
		}
		return nil
	}

	fi, err := l.afs.Stat(spec.path)
	if err != nil || !fi.IsDir() {
		return add(spec.path, nil, nil)
	}
	entries, err := l.afs.ReadDir(spec.path)
	if err != nil {
		return certificateReadError(err)
	}
	for _, e := range entries {
		if e.IsDir() || !haproxyCertDirFile(e.Name()) {
			continue
		}
		if err := add(path.Join(spec.path, e.Name()), nil, nil); err != nil {
			return err
		}
	}
	return nil
}
