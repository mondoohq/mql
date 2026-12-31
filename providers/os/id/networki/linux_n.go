// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networki

import (
	"bufio"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
)

// Compiled once: these are matched against every line of `ip addr` output.
var (
	// An interface that is down can have no flags at all: "<>".
	interfaceRegex = regexp.MustCompile(`^\d+: ([^:]+): <([^>]*)> mtu (\d+)`)
	stateRegex     = regexp.MustCompile(` state ([A-Z]+)`)
	macRegex       = regexp.MustCompile(`link/ether ([0-9a-fA-F:]+) `)
	// A point-to-point address names the other end before the prefix length:
	// "inet 10.8.0.1 peer 10.8.0.2/32".
	ipRegex  = regexp.MustCompile(`^inet ([0-9.]+)(?: peer [0-9.]+)?/([0-9]+)`)
	ip6Regex = regexp.MustCompile(`^inet6 ([0-9a-fA-F:.]+)(?: peer [0-9a-fA-F:.]+)?/([0-9]+)`)
)

// detectLinuxInterfaces detects network interfaces on Linux.
func (n *neti) detectLinuxInterfaces() ([]Interface, error) {
	var errs []error
	interfaces := []Interface{}

	// List of detectors that collect network interfaces, we stop executing them as
	// soon as one of them succeeds collecting all the information
	detectors := []func() ([]Interface, error){
		n.getLinuxCmdInterfaces,
		n.getLinuxSysfsInterfaces,
	}
	cmdDetected := false
	for i, detectFn := range detectors {
		detectedInterfaces, err := detectFn()
		if err == nil && len(detectedInterfaces) != 0 {
			interfaces = AddOrUpdateInterfaces(interfaces, detectedInterfaces)
			cmdDetected = i == 0
			break
		}
		log.Debug().Err(err).
			Msg("os.network.interface> unable to detect network interfaces")
		errs = append(errs, err)
	}

	// List of enrichment functions that collect additional information that we
	// couldn't gather in the detectors.
	enrichments := []func() ([]Interface, error){}

	// Addresses are the one thing the sysfs detector cannot answer, because the
	// kernel does not publish them under /sys/class/net. Where iproute2 is not
	// installed that left every interface with none, and network.ipv4,
	// network.ipv6, network.primaryIPv4 and ipAddress empty with it. procfs has
	// them on every Linux kernel.
	//
	// The test is whether anything was found rather than which detector ran:
	// `ip addr` reports at least the loopback address on any running host, so
	// no addresses at all means the walk that cannot see them is what answered.
	// It runs before the gateway enrichments so those have addresses to attach
	// a gateway to.
	if interfacesHaveNoIPs(interfaces) {
		known := interfaceNames(interfaces)
		enrichments = append(enrichments, func() ([]Interface, error) {
			return n.getLinuxProcfsIPs(known)
		})
	}

	enrichments = append(enrichments,
		n.getLinuxIPv4GatewayDetails,
		n.getLinuxIPv6GatewayDetails,
	)

	// `ip addr` prints PROMISC and ALLMULTI only when they were requested
	// with `ip link set`. A packet sniffer (tcpdump) or an Open vSwitch port
	// raises the kernel's counter without that, and the interface receives
	// every frame all the same; the sysfs walk reads the kernel's flags and
	// reports it. Add them to what the command detector found, so a PROMISC
	// check doesn't depend on which detector ran.
	if cmdDetected {
		known := interfaceNames(interfaces)
		enrichments = append(enrichments, func() ([]Interface, error) {
			return n.getLinuxSysfsReceiveFlags(known)
		})
	}

	// The sysfs detector already answers Virtual for every interface it walks,
	// so the enrichment has something to add only when the command detector
	// won. Asking anyway costs a second walk of /sys/class/net plus a few
	// probes per interface, and over a remote connection each of those is a
	// round trip.
	//
	// The test is whether any interface still lacks a verdict rather than
	// which detector ran: linuxInterfaceVirtual can decline to answer for a
	// single interface, and that one should still get its chance here.
	if slices.ContainsFunc(interfaces, func(i Interface) bool { return i.Virtual == nil }) {
		enrichments = append(enrichments, n.getLinuxSysfsVirtual)
	}

	for _, detectFn := range enrichments {
		detectedInterfaces, err := detectFn()
		if err != nil {
			log.Debug().Err(err).
				Msg("os.network.interface> unable to detect network interfaces")
			errs = append(errs, err)
			continue
		}
		interfaces = AddOrUpdateInterfaces(interfaces, detectedInterfaces)
	}

	if len(interfaces) == 0 {
		return interfaces, errors.Join(errs...)
	}

	return interfaces, nil
}

// linuxIPBinaries are the names `ip` is tried under. It lives in /usr/sbin or
// /sbin on several distributions, which a non-root user often does not have on
// the PATH.
var linuxIPBinaries = []string{"ip", "/usr/sbin/ip", "/sbin/ip"}

// runLinuxIP runs the first installed `ip` with the given arguments.
func (n *neti) runLinuxIP(args string) (string, error) {
	for _, bin := range linuxIPBinaries {
		cmd, err := n.connection.RunCommand(bin + " " + args)
		if err != nil {
			return "", err
		}
		stdout, err := io.ReadAll(cmd.Stdout)
		if err != nil {
			return "", err
		}
		// Shells exit with 127 for a missing command, sudo with 1 and a message.
		if cmd.ExitStatus != 0 && len(stdout) == 0 {
			stderr, _ := io.ReadAll(cmd.Stderr)
			if cmd.ExitStatus == 127 || strings.Contains(string(stderr), "command not found") {
				continue
			}
			return "", fmt.Errorf("%s %s: exit status %d: %s", bin, args, cmd.ExitStatus, strings.TrimSpace(string(stderr)))
		}
		return strings.TrimSpace(string(stdout)), nil
	}
	return "", errors.New("ip is not installed")
}

func (n *neti) getLinuxIPv4GatewayDetails() ([]Interface, error) {
	return n.getLinuxGatewayDetails("route show", IPv4)
}

func (n *neti) getLinuxIPv6GatewayDetails() ([]Interface, error) {
	return n.getLinuxGatewayDetails("-6 route show", IPv6)
}

// getLinuxGatewayDetails reads the default gateway of each interface for one
// IP version, as enrichments that set it on the interface's addresses.
func (n *neti) getLinuxGatewayDetails(args string, version IPVersion) ([]Interface, error) {
	output, err := n.runLinuxIP(args)
	if err != nil {
		log.Debug().Err(err).Str("args", args).Msg("os.network.interface> failed running ip")
		return nil, err
	}

	interfaces := []Interface{}
	for _, gw := range parseLinuxDefaultGateways(output) {
		interfaces = append(interfaces, Interface{
			Name: gw.iface,
			enrichments: func(in *Interface) {
				for i := range in.IPAddresses {
					if v, ok := in.IPAddresses[i].Version(); ok && v == version {
						in.IPAddresses[i].Gateway = gw.gateway
					}
				}
			},
		})
	}
	return interfaces, nil
}

type linuxGateway struct {
	iface   string
	gateway string
}

// parseLinuxDefaultGateways reads the default gateway of each interface out of
// `ip route show`. A default route takes several forms:
//
//	default via 172.31.16.1 dev enX0
//	default via inet6 fd05::1 dev eth0          IPv4 through an IPv6 router
//	default dev ppp0 scope link                 no gateway at all
//	default proto static metric 100             several, one per line below it
//		nexthop via 10.70.0.1 dev eth0 weight 1
//		nexthop via 10.71.0.1 dev eth1 weight 1
//
// ip prints the routes ordered by metric, so the first default route of an
// interface is the one in use.
func parseLinuxDefaultGateways(output string) []linuxGateway {
	var gateways []linuxGateway
	seen := map[string]bool{}
	inDefault := false

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if fields[0] != "nexthop" {
			inDefault = isDefaultRoute(fields[0])
		}
		if !inDefault {
			continue
		}

		var gw linuxGateway
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "via":
				gw.gateway = fields[i+1]
				if (gw.gateway == "inet" || gw.gateway == "inet6") && i+2 < len(fields) {
					gw.gateway = fields[i+2]
				}
			case "dev":
				gw.iface = fields[i+1]
			}
		}
		if gw.iface == "" || gw.gateway == "" || seen[gw.iface] {
			continue
		}
		seen[gw.iface] = true
		gateways = append(gateways, gw)
	}
	return gateways
}

func (n *neti) getLinuxSysfsInterfaces() (interfaces []Interface, err error) {
	log.Debug().Msg("os.network.interface> detecting interfaces via sysfs")

	dirEntries, err := afero.ReadDir(n.connection.FileSystem(), "/sys/class/net")
	if err != nil {
		log.Debug().Msg("os.network.interface> could not read /sys/class/net")
		return nil, err
	}

	log.Debug().Int("dir_entries", len(dirEntries)).Msg("os.network.interface> read /sys/class/net")

	for _, entry := range dirEntries {
		ifaceName := entry.Name()

		// /sys/class/net holds more than interfaces. The bonding driver keeps
		// its control file bonding_masters there, and reporting it as an
		// interface invents one with no mac, no mtu and no flags -- which it
		// did on every distribution scanned without `ip` installed, and in the
		// host namespace of a machine with the bonding module loaded.
		//
		// Filtering on IsDir cannot do this: these entries are symlinks, and
		// over SFTP IsDir is false for all of them, which is what
		// linux_sys_class_net_symlinks.toml exists to pin. So require a marker
		// every real interface carries instead.
		if !isLinuxNetworkInterface(n.connection.FileSystem(), ifaceName) {
			log.Debug().Str("entry", ifaceName).
				Msg("os.network.interface> skipping /sys/class/net entry that is not an interface")
			continue
		}

		iinterface := Interface{Name: ifaceName}

		// Read MAC Address. `ip addr` reports one for Ethernet links only
		// (link/ether); loopback, tunnels and the like have an address file
		// too, all zeros or an IPv4 address, which is no MAC.
		macAddress, err := afero.ReadFile(
			n.connection.FileSystem(),
			path.Join("/sys/class/net/", ifaceName, "address"),
		)
		if err == nil && linuxInterfaceIsEther(n.connection.FileSystem(), ifaceName) {
			iinterface.SetMAC(strings.TrimSpace(string(macAddress)))
		}

		// Read MTU
		mtu, err := afero.ReadFile(
			n.connection.FileSystem(),
			path.Join("/sys/class/net/", ifaceName, "mtu"),
		)
		if err == nil {
			iinterface.MTU = parseInt(strings.TrimSpace(string(mtu)))
		}

		iinterface.Virtual = linuxInterfaceVirtual(n.connection.FileSystem(), ifaceName)

		// Read Flags
		flags, err := afero.ReadFile(
			n.connection.FileSystem(),
			path.Join("/sys/class/net/", ifaceName, "flags"),
		)
		flagBits, flagsOK := int64(0), false
		if err == nil {
			// sysfs values end in a newline, "0x1003\n"
			flagBits, flagsOK = parseHexFlagBits(strings.TrimPrefix(strings.TrimSpace(string(flags)), "0x"))
			iinterface.Flags = hexFlagNames(flagBits)
		}

		// The kernel reports carrier only on an interface that is up, and
		// `ip` prints that as LOWER_UP; flags never carries it.
		if carrier, err := afero.ReadFile(
			n.connection.FileSystem(),
			path.Join("/sys/class/net/", ifaceName, "carrier"),
		); err == nil && strings.TrimSpace(string(carrier)) == "1" {
			iinterface.Flags = insertLinuxFlag(iinterface.Flags, "LOWER_UP")
		}

		// Read Status
		operstate, err := afero.ReadFile(
			n.connection.FileSystem(),
			path.Join("/sys/class/net/", ifaceName, "operstate"),
		)
		if err == nil {
			switch strings.TrimSpace(strings.ToLower(string(operstate))) {
			case "up":
				iinterface.Active = new(true)
			case "down", "lowerlayerdown":
				iinterface.Active = new(false)
			case "unknown":
				// Drivers that don't track carrier (loopback, tun/tap, vxlan,
				// OVS internal ports) always read "unknown". `ip` reports them
				// by the UP flag, and so does the command detector.
				if flagsOK {
					iinterface.Active = new(flagBits&linuxIffUp != 0)
				}
			}
		}

		// TODO we could fetch statistics from here, like `tx_queue_len` or `rx_bytes` and `tx_bytes`
		// iinterface.Statistics = getLinuxInterfaceStats(ifaceName)

		interfaces = append(interfaces, iinterface)
	}

	log.Debug().
		Interface("interfaces", interfaces).
		Str("detector", "cmd.sys_class_net_fs").
		Msg("os.network.interfaces> discovered")

	return
}

// IFF_* bits in the interface flags.
const (
	linuxIffUp       = 0x1
	linuxIffPromisc  = 0x100
	linuxIffAllmulti = 0x200
)

// linuxArphrdEther is ARPHRD_ETHER, the /sys/class/net/<iface>/type of an
// Ethernet link.
const linuxArphrdEther = "1"

// linuxInterfaceIsEther reports whether an interface is an Ethernet link, and
// true when its type can't be read.
func linuxInterfaceIsEther(fs afero.Fs, name string) bool {
	typ, err := afero.ReadFile(fs, path.Join("/sys/class/net", name, "type"))
	if err != nil {
		return true
	}
	return strings.TrimSpace(string(typ)) == linuxArphrdEther
}

// getLinuxSysfsReceiveFlags returns the PROMISC and ALLMULTI flags the
// kernel has set on each named interface, from /sys/class/net/<iface>/flags,
// as enrichments that add them to an interface's flags.
func (n *neti) getLinuxSysfsReceiveFlags(names []string) ([]Interface, error) {
	interfaces := []Interface{}
	for _, name := range names {
		// `ip addr` names a veth inside a container eth0@if104
		base, _, _ := strings.Cut(name, "@")
		raw, err := afero.ReadFile(n.connection.FileSystem(), path.Join("/sys/class/net", base, "flags"))
		if err != nil {
			continue
		}
		bits, ok := parseHexFlagBits(strings.TrimPrefix(strings.TrimSpace(string(raw)), "0x"))
		if !ok {
			continue
		}
		var add []string
		if bits&linuxIffAllmulti != 0 {
			add = append(add, "ALLMULTI")
		}
		if bits&linuxIffPromisc != 0 {
			add = append(add, "PROMISC")
		}
		if len(add) == 0 {
			continue
		}
		interfaces = append(interfaces, Interface{
			Name: name,
			enrichments: func(in *Interface) {
				for _, flag := range add {
					in.Flags = insertLinuxFlag(in.Flags, flag)
				}
			},
		})
	}
	return interfaces, nil
}

// linuxFlagOrder is the order iproute2 prints interface flags in
// (print_link_flags).
var linuxFlagOrder = []string{
	"NO-CARRIER", "LOOPBACK", "BROADCAST", "POINTOPOINT", "MULTICAST", "NOARP",
	"ALLMULTI", "PROMISC", "NOTRAILERS", "DEBUG", "DYNAMIC", "AUTOMEDIA",
	"PORTSEL", "MASTER", "SLAVE", "UP", "RUNNING", "LOWER_UP", "DORMANT", "ECHO",
}

// insertLinuxFlag adds flag to flags in the order `ip` prints them, unless
// it is there already.
func insertLinuxFlag(flags []string, flag string) []string {
	if slices.Contains(flags, flag) {
		return flags
	}
	rank := slices.Index(linuxFlagOrder, flag)
	for i, f := range flags {
		if slices.Index(linuxFlagOrder, f) > rank {
			return slices.Insert(flags, i, flag)
		}
	}
	return append(flags, flag)
}

// linuxIfFlags are the IFF_* bits /sys/class/net/<iface>/flags carries, in
// the order `ip link` prints them (print_link_flags in iproute2), so the list
// comes out the same on every scan.
var linuxIfFlags = []struct {
	bit  int64
	name string
}{
	{0x8, "LOOPBACK"},
	{0x2, "BROADCAST"},
	{0x10, "POINTOPOINT"},
	{0x1000, "MULTICAST"},
	{0x80, "NOARP"},
	{0x200, "ALLMULTI"},
	{0x100, "PROMISC"},
	{0x20, "NOTRAILERS"},
	{0x4, "DEBUG"},
	{0x8000, "DYNAMIC"},
	{0x4000, "AUTOMEDIA"},
	{0x2000, "PORTSEL"},
	{0x400, "MASTER"},
	{0x800, "SLAVE"},
	{linuxIffUp, "UP"},
	{0x40, "RUNNING"},
}

// parseHexFlagBits parses the hex value of /sys/class/net/<iface>/flags
// without its 0x prefix.
func parseHexFlagBits(hexStr string) (int64, bool) {
	bits, err := strconv.ParseInt(hexStr, 16, 32)
	if err != nil {
		return 0, false
	}
	return bits, true
}

// hexFlagNames names the IFF_* bits set in bits.
func hexFlagNames(bits int64) []string {
	flags := []string{}
	for _, f := range linuxIfFlags {
		if bits&f.bit != 0 {
			flags = append(flags, f.name)
		}
	}
	return flags
}

func (n *neti) getLinuxCmdInterfaces() ([]Interface, error) {
	log.Debug().Msg("os.network.interface> detecting interfaces via command line")

	output, err := n.runLinuxIP("addr show")
	log.Debug().Msg("os.network.interface> run command ip addr show")
	if err != nil {
		log.Debug().Msg("os.network.interface> failed running ip addr show")
		return nil, err
	}

	var (
		interfaces = []Interface{}
		scanner    = bufio.NewScanner(strings.NewReader(string(output)))
		// TODO @afiune we could add additional information to the interface struct like
		//  * `altname` (alternative name)
		//  * `metric` (priority or cost of a network interface)
	)

	var currentInterface *Interface
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		if matches := interfaceRegex.FindStringSubmatch(line); matches != nil {
			if currentInterface != nil {
				interfaces = append(interfaces, *currentInterface)
			}
			mtu := parseInt(matches[3])
			flags := []string{}
			if matches[2] != "" {
				flags = strings.Split(matches[2], ",")
			}
			// LOWER_UP is about the carrier, only UP says the interface is up.
			active := slices.Contains(flags, "UP")
			// An interface that is up without a carrier (an unplugged cable, a
			// tunnel nothing is attached to) is down, which is what the sysfs
			// detector reads from operstate.
			if m := stateRegex.FindStringSubmatch(line); m != nil && (m[1] == "DOWN" || m[1] == "LOWERLAYERDOWN") {
				active = false
			}
			// Virtual is deliberately left unset. `ip addr` does not report
			// it, and the name it prints does not imply it, so it is filled
			// from sysfs by getLinuxSysfsVirtual below -- one source of truth
			// for the field however the interfaces were discovered.
			currentInterface = &Interface{
				// iproute2 appends the link's parent or peer after "@"
				// (eth0@if29 for a veth, eth0.100@eth0 for a VLAN,
				// gre0@NONE), which is not part of the name
				Name:        baseInterfaceName(matches[1]),
				MTU:         mtu,
				Flags:       flags,
				Active:      &active,
				IPAddresses: []IPAddress{},
			}
		} else if currentInterface != nil {
			if matches := macRegex.FindStringSubmatch(line); matches != nil {
				// Match MAC address
				currentInterface.SetMAC(matches[1])
			} else if matches := ipRegex.FindStringSubmatch(line); matches != nil {
				// Match IPv4 address
				currentInterface.AddOrUpdateIP(NewIPv4WithPrefixLength(
					matches[1],
					parseInt(matches[2]),
				))
			} else if matches := ip6Regex.FindStringSubmatch(line); matches != nil {
				// Match IPv6 address
				ip := NewIPv6WithPrefixLength(matches[1], parseInt(matches[2]))
				currentInterface.AddOrUpdateIP(ip)
			}
		}
	}

	if currentInterface != nil {
		interfaces = append(interfaces, *currentInterface)
	}

	log.Debug().
		Interface("interfaces", interfaces).
		Str("detector", "cmd.ip_addr_show").
		Msg("os.network.interfaces> discovered")
	return interfaces, nil
}

// getLinuxSysfsVirtual reports which interfaces are virtual, for the
// interfaces sysfs knows about.
//
// It runs as an enrichment rather than inside a detector because only one
// detector runs -- `ip addr` wins where iproute2 is installed, the sysfs walk
// answers otherwise -- and the field has to mean the same thing either way.
// Before this, whether an interface was virtual depended on whether iproute2
// happened to be installed on the host being scanned.
func (n *neti) getLinuxSysfsVirtual() ([]Interface, error) {
	dirEntries, err := afero.ReadDir(n.connection.FileSystem(), "/sys/class/net")
	if err != nil {
		return nil, err
	}

	interfaces := []Interface{}
	for _, entry := range dirEntries {
		name := entry.Name()
		if !isLinuxNetworkInterface(n.connection.FileSystem(), name) {
			continue
		}
		virtual := linuxInterfaceVirtual(n.connection.FileSystem(), name)
		if virtual == nil {
			continue
		}
		interfaces = append(interfaces, Interface{Name: name, Virtual: virtual})
	}

	log.Debug().Int("interfaces", len(interfaces)).
		Msg("os.network.interface> read virtual from sysfs")
	return interfaces, nil
}

// isLinuxNetworkInterface reports whether an entry of /sys/class/net is an
// interface. Every interface carries an ifindex and an address; nothing else
// the directory holds carries either, because nothing else is a directory.
func isLinuxNetworkInterface(fs afero.Fs, name string) bool {
	for _, marker := range []string{"ifindex", "address"} {
		if ok, err := afero.Exists(fs, path.Join("/sys/class/net", name, marker)); err == nil && ok {
			return true
		}
	}
	return false
}

// linuxInterfaceVirtual reports whether an interface is synthesized by the
// kernel rather than backed by hardware, reading the only source that knows.
//
// `ip addr` cannot answer it. The command detector used to guess from the name,
// treating a veth or virbr prefix as virtual and everything else as physical,
// which missed loopback, bridges, bonds, dummies, every tunnel, and a veth
// renamed to eth0 -- which is what a veth is called inside a container, so the
// guess was wrong for both interfaces of every container scanned.
//
// Two facts, in order. A devtype names a virtual kind outright, and some of
// those still sit on a bus and so have a device link of their own (a Xen vif).
// Where there is no devtype, the device link is the test: an interface backed
// by hardware has one, and everything the kernel synthesizes does not. That
// was checked both ways against sysfs on real systems -- lo, a container veth,
// docker0, bond0 and dummy0 have no device link and resolve under
// /sys/devices/virtual, while a virtio NIC has one and resolves under
// /sys/devices/platform.
func linuxInterfaceVirtual(fs afero.Fs, name string) *bool {
	base := path.Join("/sys/class/net", name)

	// TrimSpace matters: sysfs ends the value with a newline, so an untrimmed
	// read matched no case at all and every devtype fell through to nil.
	if devtype, err := afero.ReadFile(fs, path.Join(base, "device/devtype")); err == nil {
		if virtual := isVirtualDevice(strings.TrimSpace(string(devtype))); virtual != nil {
			return virtual
		}
	}

	hasDevice, err := afero.Exists(fs, path.Join(base, "device"))
	if err != nil {
		return nil
	}
	return new(!hasDevice)
}

func isVirtualDevice(deviceType string) *bool {
	switch deviceType {
	// The device is a VIF (Xen virtual interface).
	case "vif":
		return new(true)

	// The device is a TUN (network layer) virtual network interface.
	case "tun":
		return new(true)

	// The device is a TAP (data link layer) virtual network interface.
	case "tap":
		return new(true)

	// The device is a MACVLAN virtual network interface.
	case "macvlan":
		return new(true)

	// The device is an IPVLan virtual network interface.
	case "ipvlan":
		return new(true)

	// The device is a Virtual Ethernet (veth) interface.
	case "veth":
		return new(true)

	// The device is a network bridge.
	case "bridge":
		return new(true)

	// The device is a bonded network interface (multiple NICs bonded together).
	case "bond":
		return new(true)

	// The device is a VXLAN virtual network tunnel interface.
	case "vxlan":
		return new(true)

	// The device is a GRE (Generic Routing Encapsulation) tunnel interface.
	case "gre":
		return new(true)

	// The device is a GRE TAP (Layer 2 GRE) tunnel interface.
	case "gretap":
		return new(true)

	// The device is an IPv6 GRE tunnel interface.
	case "ip6gre":
		return new(true)

	// The device is an IPv6 GRE TAP tunnel interface.
	case "ip6gretap":
		return new(true)

	// The device is an IPv6-in-IPv4 tunnel.
	case "sit":
		return new(true)

	// The device is an IPv4-in-IPv4 tunnel.
	case "ipip":
		return new(true)

	// The device is a WireGuard VPN interface.
	case "wireguard":
		return new(true)

	// The device is a Point-to-Point Protocol (PPP) interface.
	case "ppp":
		return new(true)

	// The device is an XFRM (IPsec transform) interface.
	case "xfrm":
		return new(true)

	}
	return nil
}
