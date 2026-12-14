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
}

// ipRouteCommands read every routing table with details. -d makes ip print
// the type, scope, protocol and table of every route; without it ip leaves
// out the common values (unicast, global, boot, main). ip lives in /usr/sbin
// or /sbin on most distributions, which a non-root user on RHEL 7 does not
// have on the PATH, so the absolute paths follow the bare name.
var ipRouteCommands = []string{
	"ip -d -json route show table all",
	"/usr/sbin/ip -d -json route show table all",
	"/sbin/ip -d -json route show table all",
}

// List detects network routes on Linux.
//
// The routes come from /proc/net/route and /proc/net/ipv6_route, which name
// neither the protocol, scope, preferred source and type of a route, nor the
// table of an IPv6 one. `ip -json route` reports those, so they are filled in
// from it when ip is there and speaks JSON. iproute2 4.11 (CentOS 7) and
// busybox ip do not, and those fields then stay empty. When the proc fs
// cannot be read, ip is the whole source.
func (l *linuxRouteDetector) List() ([]Route, error) {
	routes, procErr := l.getRoutesFromProcFs()

	var ipRoutes []Route
	output, err := l.ipRouteJSONOutput()
	if err == nil {
		ipRoutes, err = l.parseIpRouteJSON(output)
	}
	if err != nil {
		log.Debug().Err(err).Msg("Failed to get routes from ip route")
	}

	if procErr == nil {
		if err == nil {
			addIPRouteDetails(routes, ipRoutes)
		}
		return routes, nil
	}
	log.Debug().Err(procErr).Msg("Failed to get routes from proc fs")

	if err == nil {
		return ipRoutes, nil
	}
	return nil, errors.New("failed to get network routes")
}

// ipRouteJSONOutput runs the first of ipRouteCommands whose ip is installed
// and returns its output.
func (l *linuxRouteDetector) ipRouteJSONOutput() (string, error) {
	for _, c := range ipRouteCommands {
		cmd, err := l.conn.RunCommand(c)
		if err != nil {
			return "", err
		}
		stderr, _ := io.ReadAll(cmd.Stderr)
		if isCommandNotFound(cmd.ExitStatus, string(stderr)) {
			continue
		}
		if cmd.ExitStatus != 0 {
			return "", fmt.Errorf("%s exited with %d: %s", c, cmd.ExitStatus, strings.TrimSpace(string(stderr)))
		}
		stdout, err := io.ReadAll(cmd.Stdout)
		if err != nil {
			return "", err
		}
		return string(stdout), nil
	}
	return "", errors.New("ip is not installed")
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
		if r.Table == "" {
			r.Table = field(func(x *Route) string { return x.Table })
		}
		r.Protocol = field(func(x *Route) string { return x.Protocol })
		r.Scope = field(func(x *Route) string { return x.Scope })
		r.Source = field(func(x *Route) string { return x.Source })
		r.Type = field(func(x *Route) string { return x.Type })
	}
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

	var routes []Route
	for _, jsonRoute := range jsonRoutes {
		route := l.convertJSONRouteToRoute(jsonRoute)
		if route != nil {
			routes = append(routes, *route)
		}
	}

	return routes, nil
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

	dest := jsonRoute.Dst
	if dest == "default" {
		var family string
		if ip := net.ParseIP(jsonRoute.Gateway); ip != nil {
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
	if len(lines) < 2 {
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

		// Handle default route
		if dest.Equal(net.IPv4zero) {
			destStr = "0.0.0.0/0"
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
		// routes; blackhole carries no flag of its own here, so only the JSON
		// path can tell that one apart.
		if routeFlagsRejected(flags) {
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

		// Handle default route
		if dest.Equal(net.IPv6zero) {
			destStr = "::/0"
		}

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
