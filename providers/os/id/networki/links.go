// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networki

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// Link is what an interface is, and how it relates to the others.
type Link struct {
	// Type is the kind of device as the system names it (bond, bridge, vlan,
	// lagg), empty for a physical one and where the system names none.
	Type string
	// VLANID is the VLAN of a VLAN interface, 0 for any other.
	VLANID int
	// VLANHidden is set for a VLAN interface whose id the scan may not read.
	VLANHidden bool
	// Parent is the interface a VLAN, macvlan or ipvlan sends its traffic over.
	Parent string
	// Controller is the bond, bridge or VRF the interface is a port of.
	Controller string
}

// Links returns the relations of the interfaces by name, or nil on a platform
// whose tools are not read for them.
func Links(conn shared.Connection, pf *inventory.Platform) (map[string]Link, error) {
	n := &neti{conn, pf}
	switch {
	case pf.IsFamily(inventory.FAMILY_LINUX):
		return n.linuxLinks()
	case pf.IsFamily(inventory.FAMILY_DARWIN), pf.Name == "freebsd":
		out, err := n.RunCommand("ifconfig -a")
		if err != nil {
			return nil, err
		}
		return parseIfconfigLinks(out), nil
	}
	return nil, nil
}

func (n *neti) linuxLinks() (map[string]Link, error) {
	fs := n.connection.FileSystem()
	var links map[string]Link
	// ip is in a directory that is not on the PATH of every user
	for _, bin := range []string{"ip", "/usr/sbin/ip", "/sbin/ip"} {
		out, err := n.RunCommand(bin + " -d -o link show")
		if err != nil {
			break
		}
		if links = parseIPLinks(out); len(links) > 0 {
			break
		}
	}
	if len(links) == 0 {
		var err error
		if links, err = sysfsLinks(fs); err != nil {
			return nil, err
		}
	}

	// RHEL 6 names the bridge of a port in neither the output of ip nor the
	// master link, only here.
	for name, link := range links {
		if link.Type != "bridge" {
			continue
		}
		ports, err := afero.ReadDir(fs, path.Join("/sys/class/net", name, "brif"))
		if err != nil {
			continue
		}
		for _, port := range ports {
			if l, ok := links[port.Name()]; ok && l.Controller == "" {
				l.Controller = name
				links[port.Name()] = l
			}
		}
	}
	return links, nil
}

var (
	// 10: bond0.100@bond0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 ...
	ipLinkHeader     = regexp.MustCompile(`^\d+: ([^\s@]+)(?:@(\S+))?: <`)
	ipLinkController = regexp.MustCompile(` master (\S+)`)
	// RHEL 6 prints "vlan id 100", later releases "vlan protocol 802.1Q id 100"
	ipLinkVLAN = regexp.MustCompile(`^vlan (?:protocol \S+ )?id (\d+)`)
)

// stackedLinkTypes are the kinds whose `name@other` names the interface below.
// For the others it is the peer (veth) or nothing (gre0@NONE).
var stackedLinkTypes = []string{"vlan", "macvlan", "macvtap", "ipvlan", "ipvtap", "macsec"}

// parseIPLinks parses `ip -d -o link show`, which prints a line per interface
// whose parts are separated by backslashes: the interface, its address, and
// for a virtual one a part that starts with its kind.
//
//	10: bond0.100@bond0: <...> mtu 1500 ... \    link/ether ... \    vlan protocol 802.1Q id 100 <REORDER_HDR>
//	9: va@vb: <...> mtu 1500 qdisc noqueue master bond0 ... \    link/ether ... \    veth \    bond_slave state ACTIVE
func parseIPLinks(out string) map[string]Link {
	links := map[string]Link{}
	for line := range strings.Lines(out) {
		parts := strings.Split(line, `\`)
		header := ipLinkHeader.FindStringSubmatch(parts[0])
		if header == nil {
			continue
		}
		var link Link
		if m := ipLinkController.FindStringSubmatch(parts[0]); m != nil {
			link.Controller = m[1]
		}
		if len(parts) > 2 {
			detail := strings.TrimSpace(parts[2])
			kind, _, _ := strings.Cut(detail, " ")
			if !strings.HasSuffix(kind, "_slave") && !slices.Contains([]string{"altname", "alias", "vf"}, kind) {
				link.Type = kind
			}
			if m := ipLinkVLAN.FindStringSubmatch(detail); m != nil {
				link.VLANID, _ = strconv.Atoi(m[1])
			}
		}
		if slices.Contains(stackedLinkTypes, link.Type) {
			link.Parent = header[2]
		}
		links[header[1]] = link
	}
	return links
}

// sysfsLinks reads the relations from the kernel's files, for a system without
// iproute2.
func sysfsLinks(fs afero.Fs) (map[string]Link, error) {
	const root = "/sys/class/net"
	entries, err := afero.ReadDir(fs, root)
	if err != nil {
		return nil, err
	}

	links := map[string]Link{}
	for _, entry := range entries {
		name := entry.Name()
		dir := path.Join(root, name)
		uevent, err := afero.ReadFile(fs, path.Join(dir, "uevent"))
		if err != nil {
			// bonding_masters is a file next to the interfaces
			continue
		}
		link := Link{Type: ueventValue(uevent, "DEVTYPE")}
		if link.Type == "" {
			if ok, _ := afero.Exists(fs, path.Join(dir, "tun_flags")); ok {
				link.Type = "tun"
			}
		}
		if controller, err := afero.ReadFile(fs, path.Join(dir, "master/uevent")); err == nil {
			link.Controller = ueventValue(controller, "INTERFACE")
		}
		links[name] = link
	}

	// name | id | parent, readable by root only
	if config, err := afero.ReadFile(fs, "/proc/net/vlan/config"); err == nil {
		for line := range strings.Lines(string(config)) {
			fields := strings.Split(line, "|")
			if len(fields) != 3 {
				continue
			}
			id, err := strconv.Atoi(strings.TrimSpace(fields[1]))
			if err != nil {
				continue
			}
			name := strings.TrimSpace(fields[0])
			link := links[name]
			link.Type, link.VLANID, link.Parent = "vlan", id, strings.TrimSpace(fields[2])
			links[name] = link
		}
	} else {
		for name, link := range links {
			if link.Type == "vlan" {
				link.VLANHidden = true
				links[name] = link
			}
		}
	}

	// lower_<name> is an interface below this one: a port of a bond, bridge or
	// VRF, or the parent.
	for name, link := range links {
		if link.Parent != "" || name == loopbackName {
			continue
		}
		files, err := afero.ReadDir(fs, path.Join(root, name))
		if err != nil {
			continue
		}
		for _, file := range files {
			lower, ok := strings.CutPrefix(file.Name(), "lower_")
			if ok && links[lower].Controller != name && link.Type != "bridge" && link.Type != "bond" {
				link.Parent = lower
				links[name] = link
				break
			}
		}
	}
	return links, nil
}

func ueventValue(uevent []byte, key string) string {
	for line := range strings.Lines(string(uevent)) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			return value
		}
	}
	return ""
}

var (
	ifconfigHeader = regexp.MustCompile(`^(\S+): flags=`)
	// vlan: 100 vlanproto: 802.1q vlanpcp: 0 parent interface: lagg0
	ifconfigVLAN = regexp.MustCompile(`^vlan: (\d+) .*parent interface: (\S+)`)
)

// ifconfigDrivers are the interface groups FreeBSD names after the driver. An
// administrator can add an interface to further groups.
var ifconfigDrivers = []string{
	"bridge", "carp", "edsc", "enc", "epair", "gif", "gre", "ipsec", "lagg", "lo", "ovpn", "pflog",
	"pfsync", "stf", "tap", "tun", "vlan", "vmnet", "vxlan", "wg",
}

// parseIfconfigLinks parses `ifconfig -a` of FreeBSD and macOS.
func parseIfconfigLinks(out string) map[string]Link {
	links := map[string]Link{}
	name := ""
	// ports are listed under their lagg or bridge, before or after their own
	// section
	controllers := map[string]string{}
	for line := range strings.Lines(out) {
		if m := ifconfigHeader.FindStringSubmatch(line); m != nil {
			name = m[1]
			links[name] = Link{}
			continue
		}
		if name == "" {
			continue
		}
		link := links[name]
		line = strings.TrimSpace(line)
		key, value, _ := strings.Cut(line, ": ")
		fields := strings.Fields(value)
		switch key {
		case "vlan":
			if m := ifconfigVLAN.FindStringSubmatch(line); m != nil {
				link.Type = "vlan"
				// one that is not configured yet has VLAN 0 on <none>
				if m[2] != "<none>" {
					link.Parent = m[2]
					link.VLANID, _ = strconv.Atoi(m[1])
				}
			}
		case "member", "laggport":
			if len(fields) > 0 {
				controllers[fields[0]] = name
			}
			if key == "member" {
				link.Type = "bridge"
			}
		case "bond interfaces":
			link.Type = "bond"
			for _, port := range fields {
				controllers[port] = name
			}
		case "groups":
			for _, group := range fields {
				if link.Type == "" && slices.Contains(ifconfigDrivers, group) {
					link.Type = group
				}
			}
		}
		links[name] = link
	}
	for port, controller := range controllers {
		if link, ok := links[port]; ok {
			link.Controller = controller
			links[port] = link
		}
	}
	return links
}
