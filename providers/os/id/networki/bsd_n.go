// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networki

import (
	"bufio"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
)

// detectBSDInterfaces detects network interfaces on FreeBSD, NetBSD,
// OpenBSD, and DragonFly. (Darwin/macOS uses detectDarwinInterfaces.)
func (n *neti) detectBSDInterfaces() ([]Interface, error) {
	interfaces := []Interface{}
	detectors := []func() ([]Interface, error){
		n.getBSDIfconfigInterfaces,
		func() ([]Interface, error) { return n.getBSDGatewayDetails(interfaceNames(interfaces)) },
	}

	var errs []error
	for _, detectFn := range detectors {
		detected, err := detectFn()
		if err != nil {
			log.Debug().Err(err).Msg("os.network.interface> unable to detect network interfaces")
			errs = append(errs, err)
			continue
		}
		interfaces = AddOrUpdateInterfaces(interfaces, detected)
	}

	for i := range interfaces {
		in := &interfaces[i]
		switch {
		case !slices.Contains(in.Flags, "UP"):
			// The status line is about the link, and reads active on an
			// interface that is administratively down too.
			in.Active = new(false)
		case in.Active == nil:
			// Loopback and tunnels have no link and no status line.
			in.Active = new(slices.Contains(in.Flags, "RUNNING"))
		}
	}

	if len(interfaces) == 0 {
		return interfaces, errors.Join(errs...)
	}
	return interfaces, nil
}

// bsdIfconfigHeader matches the first line of an ifconfig stanza. NetBSD
// prefixes the flags value with "0x"; the others use a bare hex/decimal
// number. Both forms are accepted, as is the second flags word AIX prints:
// en0: flags=1e084863,81cc0<UP,BROADCAST,...>
var bsdIfconfigHeader = regexp.MustCompile(`^([^\s:]+):\s+flags=(?:0x)?[0-9a-fA-F]+(?:,[0-9a-fA-F]+)?<([^>]*)>`)

func (n *neti) getBSDIfconfigInterfaces() (interfaces []Interface, err error) {
	output, err := n.RunCommand("ifconfig -a")
	if err != nil {
		return nil, err
	}

	scanner := bufio.NewScanner(strings.NewReader(output))
	var current *Interface
	for scanner.Scan() {
		raw := scanner.Text()
		if raw == "" {
			continue
		}

		if m := bsdIfconfigHeader.FindStringSubmatch(raw); len(m) > 0 {
			if current != nil {
				interfaces = append(interfaces, *current)
			}
			current = &Interface{
				Name:    m[1],
				Virtual: bsdVirtualByName(m[1]),
			}
			if m[2] != "" {
				current.Flags = strings.Split(m[2], ",")
			}
			tokens := strings.Fields(raw)
			for i, t := range tokens {
				if t == "mtu" && i+1 < len(tokens) {
					current.MTU = parseInt(tokens[i+1])
				}
			}
			continue
		}

		if current == nil {
			continue
		}

		line := strings.TrimSpace(raw)
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		switch fields[0] {
		// MAC: "ether AA:..." (FreeBSD/DragonFly), "lladdr AA:..." (OpenBSD),
		// "address: AA:..." (NetBSD)
		case "ether", "lladdr", "address:":
			current.SetMAC(fields[1])

		case "inet":
			// Two formats:
			//   FreeBSD/OpenBSD/DragonFly: inet 1.2.3.4 netmask 0xffffff00 broadcast 1.2.3.255
			//   NetBSD:                    inet 1.2.3.4/24 broadcast 1.2.3.255 flags 0x0
			ipField := fields[1]
			if before, after, ok := strings.Cut(ipField, "/"); ok {
				current.AddOrUpdateIP(NewIPv4WithPrefixLength(
					before,
					parseInt(after),
				))
			} else if i := slices.Index(fields, "netmask"); i > 0 && i+1 < len(fields) {
				// A point-to-point address names the other end first:
				// inet 10.8.0.1 --> 10.8.0.2 netmask 0xffffff00
				current.AddOrUpdateIP(NewIPv4WithMask(ipField, fields[i+1]))
			} else if ip, ok := NewIPAddress(ipField); ok {
				current.AddOrUpdateIP(ip)
			}

		case "inet6":
			// FreeBSD/OpenBSD/DragonFly: inet6 fe80::1%em0 prefixlen 64 scopeid 0x1
			// NetBSD:                    inet6 fe80::1%wm0/64 flags 0x0 scopeid 0x1
			ipField := fields[1]
			prefix := -1
			if slash := strings.Index(ipField, "/"); slash != -1 {
				prefix = parseInt(ipField[slash+1:])
				ipField = ipField[:slash]
			}
			if pct := strings.Index(ipField, "%"); pct != -1 {
				if pct < len(ipField) {
					ipField = ipField[:pct]
				}
			}
			if prefix < 0 {
				for i, t := range fields {
					if t == "prefixlen" && i+1 < len(fields) {
						prefix = parseInt(fields[i+1])
						break
					}
				}
			}
			if prefix >= 0 {
				current.AddOrUpdateIP(NewIPv6WithPrefixLength(ipField, prefix))
			} else if ip, ok := NewIPAddress(ipField); ok {
				current.AddOrUpdateIP(ip)
			}

		case "groups:":
			// The groups name the driver whatever the interface is called, so
			// a renamed epair or bridge is still recognized.
			if current.Virtual == nil && slices.ContainsFunc(fields[1:], isBSDVirtualGroup) {
				current.Virtual = new(true)
			}

		case "status:":
			switch fields[1] {
			case "active":
				current.Active = new(true)
			case "inactive", "no":
				current.Active = new(false)
			}
		}
	}

	if current != nil {
		interfaces = append(interfaces, *current)
	}

	log.Debug().
		Interface("interfaces", interfaces).
		Str("detector", "cmd.ifconfig").
		Msg("os.network.interfaces> discovered")
	return interfaces, nil
}

// getBSDGatewayDetails extracts default-gateway info from `netstat -rn`.
// netstat prints both the Internet (IPv4) and Internet6 sections in one
// pass, so a single command covers both address families on all four
// non-Darwin BSDs.
func (n *neti) getBSDGatewayDetails(names []string) (interfaces []Interface, err error) {
	output, err := n.RunCommand("netstat -rn")
	if err != nil {
		return nil, err
	}

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(strings.TrimSpace(scanner.Text()))
		if len(fields) < 4 || !isDefaultRoute(fields[0]) {
			continue
		}

		gateway := fields[1]
		// Strip "%ifname" zone suffix from link-local IPv6 gateways
		if pct := strings.Index(gateway, "%"); pct != -1 {
			gateway = gateway[:pct]
		}

		// A default route through a tunnel has no gateway, "link#14".
		if net.ParseIP(gateway) == nil {
			continue
		}

		version := IPv4
		if strings.Contains(gateway, ":") {
			version = IPv6
		}

		netif := bsdRouteInterface(fields[2:], names)
		if netif == "" {
			continue
		}

		gw := gateway
		ver := version
		interfaces = append(interfaces, Interface{
			Name: netif,
			enrichments: func(in *Interface) {
				for i := range in.IPAddresses {
					v, ok := in.IPAddresses[i].Version()
					if !ok || v != ver {
						continue
					}
					in.IPAddresses[i].Gateway = gw
				}
			},
		})
	}
	return
}

// bsdIfnamePattern matches typical BSD interface names like em0, wm0,
// vlan100, gif0, lo0, em0.5 (vlan sub-interface).
var bsdIfnamePattern = regexp.MustCompile(`^[a-zA-Z]+\d+(\.\d+)?$`)

func isLikelyBSDIfname(s string) bool {
	return bsdIfnamePattern.MatchString(s)
}

// bsdRouteInterface finds the interface in the columns of a netstat route. The
// position of the Netif column varies (Expire may or may not be populated),
// so it is the rightmost field naming an interface.
//
// The names come from ifconfig where there are any: an interface can be
// renamed to anything ("wan", "vm-public").
func bsdRouteInterface(columns []string, names []string) string {
	for _, column := range slices.Backward(columns) {
		if slices.Contains(names, column) || (len(names) == 0 && isLikelyBSDIfname(column)) {
			return column
		}
	}
	return ""
}

// isBSDVirtualGroup reports whether an interface group belongs to a driver
// without hardware behind it.
func isBSDVirtualGroup(group string) bool {
	switch group {
	case "lo", "tun", "tap", "bridge", "epair", "vlan", "lagg", "trunk", "gif",
		"gre", "vxlan", "wg", "enc", "pflog", "pfsync", "ipsec", "carp", "stf":
		return true
	}
	return false
}

// bsdVirtualByName flags interfaces as virtual based on common BSD
// naming conventions. Only well-known virtual prefixes are reported as
// true; everything else stays nil ("unknown") rather than asserting
// physical, since BSD has no /sys/class/net to inspect.
func bsdVirtualByName(name string) *bool {
	prefixes := []string{
		"tap", "tun",
		"bridge", "vether", "veb",
		"epair",
		"vlan",
		"gif",
		"vxlan",
		"wg",
		"enc",
		"pflog", "pfsync",
		"vmnet",
		"ipsec",
		"ovpnc", "ovpns",
		"carp",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return new(true)
		}
	}
	return nil
}
