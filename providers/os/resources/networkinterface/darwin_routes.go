// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networkinterface

import (
	"bufio"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
)

// List detects network routes on macOS. It reads the table with netstat
// through the connection, so it answers for the scanned host whether mql runs
// on it or reaches it over SSH.
func (d *darwinRouteDetector) List() ([]Route, error) {
	output, err := runCommand(d.conn, d.platform, "netstat -rnW")
	if err != nil {
		return nil, errors.Wrap(err, "failed to run netstat")
	}
	return parseDarwinNetstatRoutes(output), nil
}

// The flag letters of macOS netstat -r, per netstat(1), named the way
// bsdRouteFlagsMap names the same RTF_* bits.
var darwinRouteFlags = map[rune]string{
	'1': "PROTO1",
	'2': "PROTO2",
	'3': "PROTO3",
	'B': "BLACKHOLE",
	'b': "BROADCAST",
	'C': "CLONING",
	'c': "PRCLONING",
	'D': "DYNAMIC",
	'G': "GATEWAY",
	'H': "HOST",
	'I': "IFSCOPE",
	'i': "IFREF",
	'L': "LLINFO",
	'M': "MODIFIED",
	'm': "MULTICAST",
	'R': "REJECT",
	'r': "ROUTER",
	'S': "STATIC",
	'U': "UP",
	'W': "WASCLONED",
	'X': "XRESOLVE",
	'Y': "PROXY",
	'g': "GLOBAL",
}

// parseDarwinNetstatRoutes reads macOS `netstat -rnW`, which prints one table
// per address family:
//
//	Internet:
//	Destination        Gateway            Flags               Netif Expire
//	default            192.168.64.1       UGScg                 en0
//	127                127.0.0.1          UCS                   lo0
//	192.168.64.1       86:2f:57:d2:12:64  UHLWIir               en0   1115
//
//	Internet6:
//	Destination                             Gateway                                 Flags               Netif Expire
//	default                                 fe80::842f:57ff:fed2:1264%en0           UGcg                  en0
//	fe80::%en0/64                           link#7                                  UCI                   en0
//
// netstat leaves out the host routes the kernel clones from a route with the
// PRCLONING flag, one for every destination the host has recently talked to.
// They are a cache, not configuration, and the routing socket returns them
// all.
//
// IPv4 network destinations leave out their trailing zero octets and, when it
// is the one those octets imply, the prefix length (127 is 127.0.0.0/8).
// Default routes read 0.0.0.0/0 or ::/0; host routes and IPv6 destinations
// are kept as netstat prints them, zone included. IPv6 multicast destinations
// are left out, as on the other platforms.
func parseDarwinNetstatRoutes(output string) []Route {
	routes := []Route{}
	family := ""

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()
		switch strings.TrimSpace(line) {
		case "Internet:":
			family = "ipv4"
			continue
		case "Internet6:":
			family = "ipv6"
			continue
		}
		if strings.HasSuffix(strings.TrimSpace(line), ":") {
			// any other address family netstat may print
			family = ""
			continue
		}

		// Destination Gateway Flags Netif [Expire]
		fields := strings.Fields(line)
		if family == "" || len(fields) < 4 || fields[0] == "Destination" {
			continue
		}

		flags := parseDarwinRouteFlags(fields[2])
		var dest string
		if family == "ipv4" {
			dest = darwinIPv4Destination(fields[0], hasFlag(flags, "HOST"))
		} else {
			dest = darwinIPv6Destination(fields[0])
		}
		if dest == "" {
			continue
		}
		if family == "ipv6" && strings.HasPrefix(dest, "ff") {
			continue
		}

		routes = append(routes, Route{
			Destination: dest,
			Gateway:     darwinGateway(fields[1]),
			Flags:       flags,
			Interface:   fields[3],
		})
	}

	return routes
}

// darwinIPv4Destination expands an IPv4 destination of macOS netstat. A
// network leaves out its trailing zero octets, and its prefix length when that
// is 8 bits per octet shown (127, 169.254, 192.168.64, 224.0.0/4,
// 192.168.64.1/32). A host route is a bare address.
func darwinIPv4Destination(dest string, host bool) string {
	if dest == "default" {
		return "0.0.0.0/0"
	}
	if host {
		if ip := net.ParseIP(dest).To4(); ip != nil {
			return ip.String()
		}
		return ""
	}

	addr, prefix, hasPrefix := strings.Cut(dest, "/")
	octets := strings.Split(addr, ".")
	if len(octets) > 4 {
		return ""
	}
	if !hasPrefix {
		prefix = strconv.Itoa(8 * len(octets))
	}
	for len(octets) < 4 {
		octets = append(octets, "0")
	}
	ip := net.ParseIP(strings.Join(octets, ".")).To4()
	if ip == nil {
		return ""
	}
	if n, err := strconv.Atoi(prefix); err != nil || n < 0 || n > 32 {
		return ""
	}
	return ip.String() + "/" + prefix
}

// darwinIPv6Destination validates an IPv6 destination of macOS netstat and
// keeps its zone (fe80::%en0/64).
func darwinIPv6Destination(dest string) string {
	if dest == "default" {
		return "::/0"
	}
	addr, prefix, hasPrefix := strings.Cut(dest, "/")
	if net.ParseIP(stripZone(addr)) == nil {
		return ""
	}
	if hasPrefix {
		if n, err := strconv.Atoi(prefix); err != nil || n < 0 || n > 128 {
			return ""
		}
	}
	return dest
}

// darwinGateway returns the gateway column. netstat drops the leading zero of
// each byte of a link-layer address (1:0:5e:0:0:fb); it is written out in the
// usual form (01:00:5e:00:00:fb). An IP address or link#N stays as printed.
func darwinGateway(gw string) string {
	if net.ParseIP(stripZone(gw)) != nil {
		return gw
	}
	parts := strings.Split(gw, ":")
	if len(parts) != 6 {
		return gw
	}
	for i, p := range parts {
		if len(p) == 0 || len(p) > 2 {
			return gw
		}
		if _, err := strconv.ParseUint(p, 16, 8); err != nil {
			return gw
		}
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.ToLower(strings.Join(parts, ":"))
}

func parseDarwinRouteFlags(col string) []string {
	flags := []string{}
	for _, r := range col {
		if name, ok := darwinRouteFlags[r]; ok {
			flags = append(flags, name)
		}
	}
	sort.Strings(flags)
	return flags
}
