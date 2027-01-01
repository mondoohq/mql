// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networkinterface

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
)

// ipRouteJSON represents a route entry from 'ip -json route show table all'
type ipRouteJSON struct {
	Dst      string   `json:"dst"`
	Gateway  string   `json:"gateway,omitempty"`
	Dev      string   `json:"dev"`
	Type     string   `json:"type,omitempty"`
	Protocol string   `json:"protocol,omitempty"`
	Table    string   `json:"table,omitempty"`
	Scope    string   `json:"scope,omitempty"`
	Prefsrc  string   `json:"prefsrc,omitempty"`
	Metric   int      `json:"metric,omitempty"`
	Pref     string   `json:"pref,omitempty"`
	Flags    []string `json:"flags,omitempty"`
	// Via is the gateway when it is of the other address family, an IPv4
	// route through an IPv6 router.
	Via *ipRouteVia `json:"via,omitempty"`
	// Nexthops are the paths of a multipath (ECMP) route, which has no
	// gateway and no device of its own.
	Nexthops []ipRouteNexthop `json:"nexthops,omitempty"`

	// ipv6 is set by the text parser, which reads one family at a time.
	ipv6 bool
}

type ipRouteVia struct {
	Host string `json:"host"`
}

type ipRouteNexthop struct {
	Gateway string      `json:"gateway,omitempty"`
	Via     *ipRouteVia `json:"via,omitempty"`
	Dev     string      `json:"dev"`
	Flags   []string    `json:"flags,omitempty"`
}

// ipBinaries are the names ip is tried under. It lives in /usr/sbin or /sbin
// on most distributions, which a non-root user on RHEL 7 does not have on the
// PATH, so the absolute paths follow the bare name.
var ipBinaries = []string{"ip", "/usr/sbin/ip", "/sbin/ip"}

// The arguments that read every routing table with details. -d makes ip print
// the type, scope, protocol and table of every route; without it ip leaves
// out the common values (unicast, global, boot, main).
const (
	ipRouteJSONArgs   = "-d -json route show table all"
	ipRouteTextArgsV4 = "-4 -d route show table all"
	ipRouteTextArgsV6 = "-6 -d route show table all"
)

// List detects network routes on Linux.
//
// The routes come from /proc/net/route and /proc/net/ipv6_route, which name
// neither the protocol, scope, preferred source and type of a route, nor the
// table of an IPv6 one. `ip -json route` reports those, so they are filled in
// from it when ip is there. iproute2 before 4.13 (RHEL 7, Debian 9, Ubuntu
// 16.04 and older) has no JSON output, and its text is read instead. busybox
// ip has neither the option nor the details, and those fields then stay
// empty. When the proc fs cannot be read, ip is the whole source.
func (l *linuxRouteDetector) List() ([]Route, error) {
	routes, procErr := l.getRoutesFromProcFs()

	ipRoutes, err := l.getRoutesFromIP()
	if err != nil {
		log.Debug().Err(err).Msg("Failed to get routes from ip route")
	}

	if procErr == nil {
		if err == nil {
			addIPRouteDetails(routes, ipRoutes)
			routes = addMultipathRoutes(routes, ipRoutes)
		}
		return routes, nil
	}
	log.Debug().Err(procErr).Msg("Failed to get routes from proc fs")

	if err == nil {
		return ipRoutes, nil
	}
	return nil, errors.New("failed to get network routes")
}

// getRoutesFromIP reads the routes from ip, as JSON where it has that output
// and as text where it does not.
func (l *linuxRouteDetector) getRoutesFromIP() ([]Route, error) {
	for _, bin := range ipBinaries {
		output, found, err := l.runIP(bin, ipRouteJSONArgs)
		if !found {
			continue
		}
		if err == nil {
			return l.parseIpRouteJSON(output)
		}
		log.Debug().Err(err).Msg("ip has no JSON output for routes, reading its text")

		v4, _, err := l.runIP(bin, ipRouteTextArgsV4)
		if err != nil {
			return nil, err
		}
		entries := parseIPRouteText(v4, false)
		// A kernel without IPv6 answers with an error or nothing
		if v6, _, err := l.runIP(bin, ipRouteTextArgsV6); err == nil {
			entries = append(entries, parseIPRouteText(v6, true)...)
		}
		return l.convertIPRoutes(entries), nil
	}
	return nil, errors.New("ip is not installed")
}

// runIP runs one ip binary and reports whether it is installed.
func (l *linuxRouteDetector) runIP(bin string, args string) (output string, found bool, err error) {
	c := bin + " " + args
	cmd, err := l.conn.RunCommand(c)
	if err != nil {
		return "", true, err
	}
	stderr, _ := io.ReadAll(cmd.Stderr)
	if isCommandNotFound(cmd.ExitStatus, string(stderr)) {
		return "", false, nil
	}
	if cmd.ExitStatus != 0 {
		return "", true, fmt.Errorf("%s exited with %d: %s", c, cmd.ExitStatus, strings.TrimSpace(string(stderr)))
	}
	stdout, err := io.ReadAll(cmd.Stdout)
	return string(stdout), true, err
}

// ipRouteTypes are the route types ip prints in front of the destination.
var ipRouteTypes = map[string]bool{
	"unicast": true, "local": true, "broadcast": true, "multicast": true,
	"anycast": true, "throw": true, "unreachable": true, "prohibit": true,
	"blackhole": true, "nat": true,
}

// parseIPRouteText parses the text of `ip -d route show table all` for one
// address family into what the JSON output has for it:
//
//	unicast default via 10.0.2.2 dev eth0 table main proto boot scope global
//	unicast 203.0.114.0/24 table main proto boot scope global
//		nexthop via 192.0.2.1 dev bond0 weight 1
//		nexthop via 10.0.2.2 dev eth0 weight 1
//
// iproute2 on RHEL 6 leaves out the values that are the usual ones in spite
// of -d, so these are what a route starts with.
func parseIPRouteText(output string, ipv6 bool) []ipRouteJSON {
	var routes []ipRouteJSON
	for line := range strings.Lines(output) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		if fields[0] == "nexthop" {
			if len(routes) > 0 {
				var hop ipRouteJSON
				hop.setTextFields(fields[1:])
				if hop.Dev == "" {
					continue
				}
				last := &routes[len(routes)-1]
				last.Nexthops = append(last.Nexthops, ipRouteNexthop{Gateway: hop.Gateway, Via: hop.Via, Dev: hop.Dev})
			}
			continue
		}

		route := ipRouteJSON{Type: "unicast", Table: "main", Protocol: "boot", Scope: "global", ipv6: ipv6}
		if ipRouteTypes[fields[0]] {
			route.Type = fields[0]
			fields = fields[1:]
		}
		if len(fields) == 0 {
			continue
		}
		route.Dst = fields[0]
		route.setTextFields(fields[1:])
		routes = append(routes, route)
	}
	return routes
}

// setTextFields reads the "name value" pairs of a route line.
func (r *ipRouteJSON) setTextFields(fields []string) {
	for i := 0; i+1 < len(fields); i++ {
		value := fields[i+1]
		switch fields[i] {
		case "via":
			// "via inet6 fd05::1" for a gateway of the other family
			if (value == "inet" || value == "inet6") && i+2 < len(fields) {
				r.Via = &ipRouteVia{Host: fields[i+2]}
				i++
			} else {
				r.Gateway = value
			}
		case "dev":
			r.Dev = value
		case "table":
			r.Table = value
		case "proto":
			r.Protocol = value
		case "scope":
			r.Scope = value
		case "src":
			r.Prefsrc = value
		case "metric":
			r.Metric, _ = strconv.Atoi(value)
		default:
			continue
		}
		i++
	}
}

// isCommandNotFound reports whether the shell, sudo or doas could not find
// the tool: shells exit with 127, sudo and doas with 1 and a message.
func isCommandNotFound(exit int, stderr string) bool {
	return exit == 127 || (exit != 0 && strings.Contains(stderr, "command not found"))
}

// addIPRouteDetails fills the table, protocol, scope, source and type of the
// proc fs routes from the matching `ip -json route` routes. A route matches
// on destination, gateway, interface and metric, and on the table when the
// proc fs route names one (main, for IPv4). When several ip routes match and
// disagree on a field, for example the same prefix in two tables, that field
// stays empty rather than taking either value.
func addIPRouteDetails(routes []Route, ipRoutes []Route) {
	byKey := map[string][]*Route{}
	for i := range ipRoutes {
		k := routeMatchKey(&ipRoutes[i])
		byKey[k] = append(byKey[k], &ipRoutes[i])
	}

	for i := range routes {
		r := &routes[i]
		var candidates []*Route
		for _, c := range byKey[routeMatchKey(r)] {
			if r.Table == "" || r.Table == c.Table {
				candidates = append(candidates, c)
			}
		}
		if len(candidates) == 0 {
			continue
		}
		field := func(get func(*Route) string) string {
			v := get(candidates[0])
			for _, c := range candidates[1:] {
				if get(c) != v {
					return ""
				}
			}
			return v
		}
		if r.Gateway == "" {
			// /proc/net/route has no room for an IPv6 gateway
			r.Gateway = field(func(x *Route) string { return x.Gateway })
		}
		if r.Table == "" {
			r.Table = field(func(x *Route) string { return x.Table })
		}
		r.Protocol = field(func(x *Route) string { return x.Protocol })
		r.Scope = field(func(x *Route) string { return x.Scope })
		r.Source = field(func(x *Route) string { return x.Source })
		r.Type = field(func(x *Route) string { return x.Type })
	}
}

// addMultipathRoutes adds the paths of IPv4 multipath routes that
// /proc/net/route leaves out: it prints the first one only.
func addMultipathRoutes(routes []Route, ipRoutes []Route) []Route {
	have := map[string]bool{}
	for i := range routes {
		have[routeMatchKey(&routes[i])] = true
	}
	for i := range ipRoutes {
		r := ipRoutes[i]
		if !r.multipath || r.Table != "main" || strings.Contains(r.Destination, ":") {
			continue
		}
		key := routeMatchKey(&r)
		if have[key] {
			continue
		}
		have[key] = true
		// Written the way the proc fs source writes it
		r.Destination, _, _ = strings.Cut(key, "|")
		r.Flags = []string{"UP"}
		if r.Gateway != "" {
			r.Flags = []string{"GATEWAY", "UP"}
		}
		routes = append(routes, r)
	}
	return routes
}

// routeMatchKey writes a route the same way for both sources. ip names the
// default route "default", a host route by its bare address, and gives an
// IPv6 route without a next hop no gateway; the proc fs source writes
// 0.0.0.0/0 or ::/0, a /32 or /128 prefix, and ::.
func routeMatchKey(r *Route) string {
	dest := r.Destination
	switch dest {
	case "0.0.0.0", "0.0.0.0/0":
		dest = "0.0.0.0/0"
	case "::", "::/0":
		dest = "::/0"
	default:
		if !strings.Contains(dest, "/") {
			if ip := net.ParseIP(dest); ip != nil {
				if ip.To4() != nil {
					dest += "/32"
				} else {
					dest += "/128"
				}
			}
		}
	}
	gw := r.Gateway
	if gw == "" && strings.Contains(dest, ":") {
		gw = "::"
	}
	if !strings.Contains(dest, ":") && strings.Contains(gw, ":") {
		// An IPv4 route through an IPv6 router: the proc fs source has no
		// gateway for it.
		gw = ""
	}
	return dest + "|" + gw + "|" + r.Interface + "|" + strconv.FormatInt(r.Metric, 10)
}

func (l *linuxRouteDetector) getRoutesFromProcFs() ([]Route, error) {
	ipv4Data, err := afero.ReadFile(l.conn.FileSystem(), "/proc/net/route")
	if err != nil {
		return nil, errors.Wrap(err, "failed to read /proc/net/route")
	}

	ipv4Routes, err := l.parseLinuxRoutesFromProc(string(ipv4Data))
	if err != nil {
		return nil, errors.Wrap(err, "failed to parse IPv4 routes from /proc/net/route")
	}

	ipv6Data, err := afero.ReadFile(l.conn.FileSystem(), "/proc/net/ipv6_route")
	var ipv6Routes []Route
	if err == nil {
		ipv6Routes, err = l.parseLinuxIPv6RoutesFromProc(string(ipv6Data))
		if err != nil {
			// Some alpine systems may not have IPv6 enabled
			log.Debug().Err(err).Msg("Failed to parse IPv6 routes from /proc/net/ipv6_route")
			ipv6Routes = []Route{}
		}
	}
	return append(ipv4Routes, ipv6Routes...), nil
}

// parseIpRouteJSON parses JSON output from 'ip -json route show table all'
func (l *linuxRouteDetector) parseIpRouteJSON(output string) ([]Route, error) {
	var jsonRoutes []ipRouteJSON
	if err := json.Unmarshal([]byte(output), &jsonRoutes); err != nil {
		return nil, errors.Wrap(err, "failed to parse ip route JSON output")
	}
	return l.convertIPRoutes(jsonRoutes), nil
}

// convertIPRoutes converts the entries of ip, one route per path.
func (l *linuxRouteDetector) convertIPRoutes(jsonRoutes []ipRouteJSON) []Route {
	var routes []Route
	for _, jsonRoute := range jsonRoutes {
		if len(jsonRoute.Nexthops) == 0 {
			if route := l.convertJSONRouteToRoute(jsonRoute); route != nil {
				routes = append(routes, *route)
			}
			continue
		}
		for _, hop := range jsonRoute.Nexthops {
			hopRoute := jsonRoute
			hopRoute.Gateway, hopRoute.Via, hopRoute.Dev, hopRoute.Flags = hop.Gateway, hop.Via, hop.Dev, hop.Flags
			if route := l.convertJSONRouteToRoute(hopRoute); route != nil {
				route.multipath = true
				routes = append(routes, *route)
			}
		}
	}

	return routes
}

// convertJSONRouteToRoute converts an ipRouteJSON to a Route
func (l *linuxRouteDetector) convertJSONRouteToRoute(jsonRoute ipRouteJSON) *Route {
	// `ip route show table all` includes the entries the kernel installs to
	// discard traffic. They are not paths anything travels over, and counting
	// an unreachable ::/0 as a default route makes a host without IPv6
	// connectivity look like it has some.
	switch jsonRoute.Type {
	case "unreachable", "blackhole", "prohibit", "throw":
		return nil
	}

	route := &Route{
		Interface: jsonRoute.Dev,
		Gateway:   jsonRoute.Gateway,
		Table:     jsonRoute.Table,
		Protocol:  jsonRoute.Protocol,
		Scope:     jsonRoute.Scope,
		Metric:    int64(jsonRoute.Metric),
		Source:    jsonRoute.Prefsrc,
		Type:      jsonRoute.Type,
	}

	if route.Gateway == "" && jsonRoute.Via != nil {
		route.Gateway = jsonRoute.Via.Host
	}

	dest := jsonRoute.Dst
	if dest == "default" {
		var family string
		if jsonRoute.Pref != "" || jsonRoute.ipv6 {
			// Router preference exists for IPv6 routes only, and ip prints it
			// for all of them. A default route through a tunnel has neither a
			// gateway nor a source to tell the family by.
			family = "v6"
		} else if ip := net.ParseIP(jsonRoute.Gateway); ip != nil {
			if ip.To4() != nil {
				family = "v4"
			} else {
				family = "v6"
			}
		} else if ip := net.ParseIP(jsonRoute.Prefsrc); ip != nil {
			if ip.To4() != nil {
				family = "v4"
			} else {
				family = "v6"
			}
		}

		if family == "v6" {
			dest = "::"
		} else {
			dest = "0.0.0.0"
		}
	}
	route.Destination = dest
	route.Flags = jsonRoute.Flags

	return route
}

// parseLinuxRoutesFromProc parses IPv4 routes from /proc/net/route output
// Format: Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
func (l *linuxRouteDetector) parseLinuxRoutesFromProc(output string) ([]Route, error) {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	// The header on its own is a host without IPv4 routes, one that is
	// IPv6-only or has no network.
	if !strings.HasPrefix(lines[0], "Iface") {
		return nil, errors.New("invalid /proc/net/route format")
	}

	// Skip header line
	var routes []Route
	for i := 1; i < len(lines); i++ {
		line := strings.Fields(lines[i])
		if len(line) < 11 {
			continue
		}

		iface := line[0]
		destHex := line[1]
		gatewayHex := line[2]
		flagsHex := line[3]
		maskHex := line[7]

		// Parse hex values
		dest, err := hexToIP(destHex)
		if err != nil {
			continue
		}
		gateway, err := hexToIP(gatewayHex)
		if err != nil {
			continue
		}
		mask, err := hexToIP(maskHex)
		if err != nil {
			continue
		}

		destStr := dest.String()
		// Calculate CIDR from netmask
		if mask.To4() != nil {
			ones, _ := net.IPMask(mask.To4()).Size()
			destStr = fmt.Sprintf("%s/%d", dest.String(), ones)
		}

		// Parse flags (hex to int)
		flagsInt, err := strconv.ParseUint(flagsHex, 16, 32)
		if err != nil {
			flagsInt = 0
		}

		flags := parseLinuxRouteFlags(int64(flagsInt))
		var metric int64
		if v, err := strconv.ParseInt(line[6], 10, 64); err == nil {
			metric = v
		}

		// Same discard entries the IPv6 table and `ip route` paths drop. The
		// kernel's fib_flag_trans sets RTF_REJECT for unreachable and prohibit
		// routes; blackhole carries no flag of its own here, but like the
		// others it has no device, which the kernel prints as "*".
		if routeFlagsRejected(flags) || iface == "*" {
			continue
		}

		// Handle gateway
		gatewayStr := gateway.String()
		if gateway.Equal(net.IPv4zero) {
			gatewayStr = ""
		}

		routes = append(routes, Route{
			Destination: destStr,
			Gateway:     gatewayStr,
			Flags:       flags,
			Interface:   iface,
			Table:       "main",
			Metric:      metric,
		})
	}

	return routes, nil
}

// parseLinuxIPv6RoutesFromProc parses IPv6 routes from /proc/net/ipv6_route output
// Format: destination dest_prefix_len source src_prefix_len next_hop metric ref use flags device
func (l *linuxRouteDetector) parseLinuxIPv6RoutesFromProc(output string) ([]Route, error) {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) == 0 {
		return []Route{}, nil
	}

	var routes []Route
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}

		destHex := fields[0]
		prefixLenHex := fields[1] // Destination prefix length (stored as hex string representing decimal)
		nextHopHex := fields[4]   // Next hop is at index 4
		flagsHex := fields[8]
		device := fields[9]

		// Parse destination IPv6 address (32 hex chars = 128 bits)
		dest, err := hexToIPv6(destHex)
		if err != nil {
			continue
		}

		// Parse prefix length (hex string representing decimal value)
		// "00" = 0, "80" = 128 (hex 0x80 = decimal 128)
		prefixLen, err := strconv.ParseInt(prefixLenHex, 16, 32)
		if err != nil {
			continue
		}

		// Format destination with CIDR
		destStr := fmt.Sprintf("%s/%d", dest.String(), int(prefixLen))

		// Parse next hop
		nextHop, err := hexToIPv6(nextHopHex)
		var gatewayStr string
		if err == nil && !nextHop.Equal(net.IPv6zero) {
			gatewayStr = nextHop.String()
		} else {
			gatewayStr = "::"
		}

		// Filter out IPv6 multicast routes (ff00::/8) to match osquery results
		if strings.HasPrefix(destStr, "ff00::") || strings.HasPrefix(destStr, "ff") {
			continue
		}

		flagsInt, err := strconv.ParseUint(flagsHex, 16, 64)
		if err != nil {
			flagsInt = 0
		}
		flags := parseLinuxIPv6RouteFlags(int64(flagsInt))

		// The kernel installs a reject route for every destination it knows is
		// unreachable, including a ::/0 one on hosts with no IPv6 default
		// route. Those discard traffic rather than carry it, so reporting them
		// makes a host look like it has a default route when it does not.
		if routeFlagsRejected(flags) {
			continue
		}

		// The metric sits in the sixth column as a hex value.
		var metric int64
		if v, err := strconv.ParseInt(fields[5], 16, 64); err == nil {
			metric = v
		}

		// /proc/net/ipv6_route holds the routes of every table and names
		// none of them, so the table stays empty rather than claiming main.
		routes = append(routes, Route{
			Destination: destStr,
			Gateway:     gatewayStr,
			Flags:       flags,
			Interface:   device,
			Metric:      metric,
		})
	}

	return routes, nil
}

// hexToIP converts a hex string (little-endian) to net.IP (IPv4)
func hexToIP(hexStr string) (net.IP, error) {
	val, err := strconv.ParseUint(hexStr, 16, 32)
	if err != nil {
		return nil, err
	}
	// Convert from little-endian to IP
	bytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(bytes, uint32(val))
	return net.IPv4(bytes[0], bytes[1], bytes[2], bytes[3]), nil
}

// hexToIPv6 converts a hex string (32 hex chars) to net.IP (IPv6)
func hexToIPv6(hexStr string) (net.IP, error) {
	if len(hexStr) != 32 {
		return nil, fmt.Errorf("invalid IPv6 hex string length: %d", len(hexStr))
	}

	ip := make(net.IP, 16)
	_, err := hex.Decode(ip, []byte(hexStr))
	if err != nil {
		return nil, err
	}

	return ip, nil
}
