// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package networki

import (
	"os"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

// Measured: Debian 13.8 (iproute2 6.15), 2026-12-31, some interfaces and
// settings left out.
const ipLinksDebian13 = `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00 promiscuity 0 allmulti 0 minmtu 0 maxmtu 0 
2: gre0@NONE: <NOARP> mtu 1476 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/gre 0.0.0.0 brd 0.0.0.0 promiscuity 0 allmulti 0 minmtu 0 maxmtu 0 \    gre remote any local any ttl inherit nopmtudisc 
8: q0@p0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\    link/ether 6a:94:ef:ae:93:25 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \    veth 
9: p0@q0: <BROADCAST,MULTICAST,SLAVE,UP,LOWER_UP> mtu 1500 qdisc noqueue master bond0 state UP mode DEFAULT group default qlen 1000\    link/ether 2a:ec:87:96:6b:35 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \    veth \    bond_slave state ACTIVE mii_status UP link_failure_count 0 perm_hwaddr 2a:ec:87:96:6b:35 queue_id 0 prio 0 
13: p2@q2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue master br0 state UP mode DEFAULT group default qlen 1000\    link/ether 6e:c5:47:7d:bd:73 brd ff:ff:ff:ff:ff:ff promiscuity 1 allmulti 1 minmtu 68 maxmtu 65535 \    veth \    bridge_slave state forwarding priority 32 cost 2 hairpin off guard off root_block off fastleave off learning on flood on port_id 0x8001 port_no 0x1 designated_port 32769 designated_cost 0 designated_bridge 8000.6e:c5:47:7d:bd:73 designated_root 8000.6e:c5:47:7d:bd:73 hold_timer    0.00 message_age_timer    0.00 forward_delay_timer    0.00 topology_change_ack 0 config_pending 0 proxy_arp off proxy_arp_wifi off mcast_router 1 mcast_fast_leave off mcast_flood on bcast_flood on mcast_to_unicast off neigh_suppress off neigh_vlan_suppress off group_fwd_mask 0 group_fwd_mask_str 0x0 vlan_tunnel off isolated off locked off mab off 
16: bond0: <BROADCAST,MULTICAST,MASTER,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\    link/ether 2a:ec:87:96:6b:35 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \    bond mode active-backup active_slave p0 miimon 100
18: svlan@bond0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\    link/ether 2a:ec:87:96:6b:35 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 0 maxmtu 65535 \    vlan protocol 802.1ad id 200 <REORDER_HDR> 
19: qinq@svlan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\    link/ether 2a:ec:87:96:6b:35 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 0 maxmtu 65535 \    vlan protocol 802.1Q id 201 <REORDER_HDR> 
20: br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\    link/ether 6e:c5:47:7d:bd:73 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \    bridge forward_delay 1500 hello_time 200 max_age 2000 ageing_time 30000 stp_state 0 priority 32768 vlan_filtering 0 vlan_protocol 802.1Q bridge_id 8000.6e:c5:47:7d:bd:73 designated_root 8000.6e:c5:47:7d:bd:73 root_port 0 root_path_cost 0 topology_change 0 topology_change_detected 0 hello_timer    0.00 tcn_timer    0.00 topology_change_timer    0.00 gc_timer  223.70 fdb_n_learned 0 fdb_max_learned 0 vlan_default_pvid 1 vlan_stats_enabled 0 vlan_stats_per_port 0 group_fwd_mask 0 group_address 01:80:c2:00:00:00 mcast_snooping 1 no_linklocal_learn 0 mcast_vlan_snooping 0 mst_enabled 0 mcast_router 1 mcast_query_use_ifaddr 0 mcast_querier 0 mcast_hash_elasticity 16 mcast_hash_max 4096 mcast_last_member_count 2 mcast_startup_query_count 2 mcast_last_member_interval 100 mcast_membership_interval 26000 mcast_querier_interval 25500 mcast_query_interval 12500 mcast_query_response_interval 1000 mcast_startup_query_interval 3124 mcast_stats_enabled 0 mcast_igmp_version 2 mcast_mld_version 1 nf_call_iptables 0 nf_call_ip6tables 0 nf_call_arptables 0 
21: mv0@p3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\    link/ether 16:fc:48:65:2f:91 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \    macvlan mode bridge bcqueuelen 1000 usedbcqueuelen 1000 
22: ipv0@bond0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/ether 2a:ec:87:96:6b:35 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \    ipvlan  mode l2 bridge 
23: vx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/ether 16:ed:08:d1:6f:07 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \    vxlan id 42 local 192.0.2.10 srcport 0 0 dstport 4789 ttl auto ageing 300 
24: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/none  promiscuity 0 allmulti 0 minmtu 0 maxmtu 2147483552 \    wireguard 
26: tun0: <NO-CARRIER,POINTOPOINT,MULTICAST,NOARP,UP> mtu 1500 qdisc fq_codel state DOWN mode DEFAULT group default qlen 500\    link/none  promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \    tun type tun pi off vnet_hdr off persist on 
27: vrf-blue: <NOARP,MASTER,UP,LOWER_UP> mtu 65575 qdisc noqueue state UP mode DEFAULT group default qlen 1000\    link/ether 0a:12:5b:b2:df:02 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 1280 maxmtu 65575 \    vrf table 1005 
28: dvrf: <BROADCAST,NOARP,UP,LOWER_UP> mtu 1500 qdisc noqueue master vrf-blue state UNKNOWN mode DEFAULT group default qlen 1000\    link/ether e2:18:6b:fb:70:ca brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 0 maxmtu 0 \    dummy \    vrf_slave table 1005 
`

func TestParseIPLinks(t *testing.T) {
	links := parseIPLinks(ipLinksDebian13)
	assert.Equal(t, map[string]Link{
		"lo":       {},
		"gre0":     {Type: "gre"},
		"q0":       {Type: "veth"},
		"p0":       {Type: "veth", Controller: "bond0"},
		"p2":       {Type: "veth", Controller: "br0"},
		"bond0":    {Type: "bond"},
		"svlan":    {Type: "vlan", VLANID: 200, Parent: "bond0"},
		"qinq":     {Type: "vlan", VLANID: 201, Parent: "svlan"},
		"br0":      {Type: "bridge"},
		"mv0":      {Type: "macvlan", Parent: "p3"},
		"ipv0":     {Type: "ipvlan", Parent: "bond0"},
		"vx0":      {Type: "vxlan"},
		"wg0":      {Type: "wireguard"},
		"tun0":     {Type: "tun"},
		"vrf-blue": {Type: "vrf"},
		"dvrf":     {Type: "dummy", Controller: "vrf-blue"},
	}, links)
}

// Measured: CentOS 6.10, 2026-12-31. A user without /sbin on the PATH has no
// ip, and the output does not say that vb is a port of br0, brif does.
func TestLinuxLinksCentOS6(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"ip -d -o link show":           {ExitStatus: 127},
			"/usr/sbin/ip -d -o link show": {ExitStatus: 127},
			"/sbin/ip -d -o link show": {Stdout: `2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast state UP qlen 1000\    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff promiscuity 0 
3: bond0: <BROADCAST,MULTICAST,MASTER,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP \    link/ether fe:77:60:7f:b2:d5 brd ff:ff:ff:ff:ff:ff promiscuity 0 \    bond 
8: vb: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast state UP qlen 1000\    link/ether 52:5e:55:62:be:83 brd ff:ff:ff:ff:ff:ff promiscuity 1 \    veth 
9: va: <BROADCAST,MULTICAST,SLAVE,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast master bond0 state UP qlen 1000\    link/ether fe:77:60:7f:b2:d5 brd ff:ff:ff:ff:ff:ff promiscuity 0 \    veth 
10: bond0.100@bond0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP \    link/ether fe:77:60:7f:b2:d5 brd ff:ff:ff:ff:ff:ff promiscuity 0 \    vlan id 100 <REORDER_HDR> 
11: br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UNKNOWN \    link/ether b6:14:45:0b:87:78 brd ff:ff:ff:ff:ff:ff promiscuity 0 \    bridge forward_delay 1499 hello_time 199 max_age 1999 
12: gre1@NONE: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1476 qdisc noqueue state UNKNOWN \    link/gre 192.0.2.10 peer 192.0.2.20 promiscuity 0 \    gre remote 192.0.2.20 local 192.0.2.10 ttl inherit 
`},
		},
		Files: map[string]*mock.MockFileData{
			"/sys/class/net/br0/brif":    {Path: "/sys/class/net/br0/brif", StatData: mock.FileInfo{Mode: os.ModeDir | 0o755, IsDir: true}},
			"/sys/class/net/br0/brif/vb": {Path: "/sys/class/net/br0/brif/vb"},
		},
	}))
	require.NoError(t, err)

	links, err := Links(conn, &inventory.Platform{Name: "centos", Family: []string{"redhat", "linux", "unix", "os"}})
	require.NoError(t, err)
	assert.Equal(t, map[string]Link{
		"eth0":      {},
		"bond0":     {Type: "bond"},
		"va":        {Type: "veth", Controller: "bond0"},
		"vb":        {Type: "veth", Controller: "br0"},
		"bond0.100": {Type: "vlan", VLANID: 100, Parent: "bond0"},
		"br0":       {Type: "bridge"},
		"gre1":      {Type: "gre"},
	}, links)
}

// Measured: the interfaces of the Debian 13 host above as sysfs has them.
func TestSysfsLinks(t *testing.T) {
	const vlanConfig = "/proc/net/vlan/config"
	fs := afero.NewMemMapFs()
	for path, content := range map[string]string{
		"/sys/class/net/bonding_masters":       "bond0\n",
		"/sys/class/net/bond0/uevent":          "DEVTYPE=bond\nINTERFACE=bond0\nIFINDEX=16\n",
		"/sys/class/net/bond0/lower_p0/uevent": "INTERFACE=p0\nIFINDEX=9\n",
		"/sys/class/net/p0/uevent":             "INTERFACE=p0\nIFINDEX=9\n",
		"/sys/class/net/p0/master/uevent":      "DEVTYPE=bond\nINTERFACE=bond0\nIFINDEX=16\n",
		"/sys/class/net/svlan/uevent":          "DEVTYPE=vlan\nINTERFACE=svlan\nIFINDEX=18\n",
		"/sys/class/net/svlan/lower_bond0/x":   "",
		"/sys/class/net/ipv0/uevent":           "INTERFACE=ipv0\nIFINDEX=22\n",
		"/sys/class/net/ipv0/lower_bond0/x":    "",
		"/sys/class/net/tun0/uevent":           "INTERFACE=tun0\nIFINDEX=26\n",
		"/sys/class/net/tun0/tun_flags":        "0x1801\n",
		"/sys/class/net/vrf-blue/uevent":       "INTERFACE=vrf-blue\nIFINDEX=27\n",
		"/sys/class/net/vrf-blue/lower_dvrf/x": "",
		"/sys/class/net/dvrf/uevent":           "INTERFACE=dvrf\nIFINDEX=28\n",
		"/sys/class/net/dvrf/master/uevent":    "INTERFACE=vrf-blue\nIFINDEX=27\n",
		vlanConfig:                             "VLAN Dev name\t | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\nsvlan          | 200  | bond0\n",
	} {
		require.NoError(t, afero.WriteFile(fs, path, []byte(content), 0o644))
	}
	want := map[string]Link{
		"bond0":    {Type: "bond"},
		"p0":       {Controller: "bond0"},
		"svlan":    {Type: "vlan", VLANID: 200, Parent: "bond0"},
		"ipv0":     {Parent: "bond0"},
		"tun0":     {Type: "tun"},
		"vrf-blue": {},
		"dvrf":     {Controller: "vrf-blue"},
	}
	links, err := sysfsLinks(fs)
	require.NoError(t, err)
	assert.Equal(t, want, links)

	// The file is readable by root only.
	require.NoError(t, fs.Remove(vlanConfig))
	want["svlan"] = Link{Type: "vlan", VLANHidden: true, Parent: "bond0"}
	links, err = sysfsLinks(fs)
	require.NoError(t, err)
	assert.Equal(t, want, links)
}

func TestParseIfconfigLinks(t *testing.T) {
	// Measured: FreeBSD 15.2, 2026-12-31, some interfaces and lines left out.
	links := parseIfconfigLinks(`vtnet0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
	groups: lo
epair0a: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
	groups: epair
epair1b: flags=1008942<BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
	groups: epair
epair2b: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
	groups: epair
lagg0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
	laggproto failover lagghash l2,l3,l4
	laggport: epair0a flags=5<MASTER,ACTIVE>
	laggport: epair1a flags=0<>
	groups: lagg
lagg0.100: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
	groups: vlan
	vlan: 100 vlanproto: 802.1q vlanpcp: 0 parent interface: lagg0
vm-public: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
	id 00:00:00:00:00:00 priority 32768 hellotime 2 fwddelay 15
	maxage 20 holdcnt 6 proto rstp maxaddr 2000 timeout 1200
	root id 00:00:00:00:00:00 priority 32768 ifcost 0 port 0
	bridge flags=0<>
	member: epair1b flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>
	        port 7 priority 128 path cost 2000 vlan protocol 802.1q
	groups: bridge
tun0: flags=1008051<UP,POINTOPOINT,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 1500
	groups: tun
`)
	assert.Equal(t, map[string]Link{
		"vtnet0":    {},
		"lo0":       {Type: "lo"},
		"epair0a":   {Type: "epair", Controller: "lagg0"},
		"epair1b":   {Type: "epair", Controller: "vm-public"},
		"epair2b":   {Type: "epair"},
		"lagg0":     {Type: "lagg"},
		"lagg0.100": {Type: "vlan", VLANID: 100, Parent: "lagg0"},
		"vm-public": {Type: "bridge"},
		"tun0":      {Type: "tun"},
	}, links)

	// Measured: macOS 27.3 bridge0, 2026-12-31. The bond and the VLANs are
	// synthetic, in the format of its ifconfig; no target showed them.
	links = parseIfconfigLinks(`en1: flags=8963<UP,BROADCAST,SMART,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	member: en1 flags=3<LEARNING,DISCOVER>
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
bond0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	bond interfaces: en5
vlan0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	vlan: 30 parent interface: bond0
vlan1: flags=8842<BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	vlan: 0 parent interface: <none>
`)
	assert.Equal(t, map[string]Link{
		"en1":     {Controller: "bridge0"},
		"bridge0": {Type: "bridge"},
		"en5":     {Controller: "bond0"},
		"bond0":   {Type: "bond"},
		"vlan0":   {Type: "vlan", VLANID: 30, Parent: "bond0"},
		"vlan1":   {Type: "vlan"},
	}, links)
}
