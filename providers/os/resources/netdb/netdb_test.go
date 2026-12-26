// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package netdb

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func open(t *testing.T, name string) *os.File {
	t.Helper()
	f, err := os.Open("testdata/" + name)
	require.NoError(t, err)
	t.Cleanup(func() { f.Close() })
	return f
}

func TestParseHosts(t *testing.T) {
	// Measured: /etc/hosts Docker Engine writes into an alpine:3.20
	// container, 2026-12-23.
	t.Run("docker", func(t *testing.T) {
		hosts, err := ParseHosts(open(t, "docker.hosts"))
		require.NoError(t, err)
		assert.Equal(t, []Host{
			{Line: 1, IP: "127.0.0.1", Name: "localhost", Aliases: []string{}},
			{Line: 2, IP: "172.17.0.2", Name: "95eaf3a39879", Aliases: []string{}},
		}, hosts)
	})

	// Synthetic: the shapes hosts(5) allows, and lines the resolver skips.
	t.Run("shapes", func(t *testing.T) {
		hosts, err := ParseHosts(strings.NewReader(strings.Join([]string{
			"# a comment",
			"",
			"127.0.1.1\tbox.example.com box   # trailing comment",
			"::1 localhost ip6-localhost ip6-loopback",
			"fe80::1%eth0 router",
			"0.0.0.0 ads.example.com",
			"not-an-ip host",
			"10.0.0.1",
			"300.1.1.1 bad",
		}, "\n")))
		require.NoError(t, err)
		assert.Equal(t, []Host{
			{Line: 3, IP: "127.0.1.1", Name: "box.example.com", Aliases: []string{"box"}},
			{Line: 4, IP: "::1", Name: "localhost", Aliases: []string{"ip6-localhost", "ip6-loopback"}},
			{Line: 5, IP: "fe80::1%eth0", Name: "router", Aliases: []string{}},
			{Line: 6, IP: "0.0.0.0", Name: "ads.example.com", Aliases: []string{}},
		}, hosts)
	})

	// Synthetic: an empty file has no entries.
	t.Run("empty", func(t *testing.T) {
		hosts, err := ParseHosts(strings.NewReader(""))
		require.NoError(t, err)
		assert.Empty(t, hosts)
	})
}

func TestParseServices(t *testing.T) {
	// Measured: /etc/services of netbase 6.4 on Ubuntu 24.04, byte-identical
	// to the one alpine-baselayout-data 3.6.5 ships in alpine:3.20,
	// 2026-12-23. `getent services` on the Ubuntu host lists 318 entries.
	t.Run("netbase", func(t *testing.T) {
		services, err := ParseServices(open(t, "netbase6.4.services"))
		require.NoError(t, err)
		assert.Len(t, services, 318)
		byKey := map[string]Service{}
		for _, s := range services {
			byKey[s.Name+"/"+s.Protocol] = s
		}
		// getent services 23/tcp: telnet 23/tcp
		assert.Equal(t, int64(23), byKey["telnet/tcp"].Port)
		assert.Equal(t, int64(53), byKey["domain/udp"].Port)
		assert.Equal(t, []string{"www"}, byKey["http/tcp"].Aliases)
	})

	// Synthetic: lines the resolver skips.
	t.Run("skipped", func(t *testing.T) {
		services, err := ParseServices(strings.NewReader(strings.Join([]string{
			"ssh 22/tcp # SSH",
			"noproto 23",
			"empty 24/",
			"big 70000/tcp",
			"neg -1/tcp",
			"name-only",
			"sctp-svc 9/sctp alias1 alias2",
		}, "\n")))
		require.NoError(t, err)
		assert.Equal(t, []Service{
			{Line: 1, Name: "ssh", Port: 22, Protocol: "tcp", Aliases: []string{}},
			{Line: 7, Name: "sctp-svc", Port: 9, Protocol: "sctp", Aliases: []string{"alias1", "alias2"}},
		}, services)
	})
}

func TestParseProtocols(t *testing.T) {
	// Measured: /etc/protocols of netbase 6.4 (identical in alpine:3.20),
	// 2026-12-23. `getent protocols` lists 57 entries.
	t.Run("netbase", func(t *testing.T) {
		protocols, err := ParseProtocols(open(t, "netbase6.4.protocols"))
		require.NoError(t, err)
		assert.Len(t, protocols, 57)
		byName := map[string]Protocol{}
		for _, p := range protocols {
			byName[p.Name] = p
		}
		// getent protocols 58: ipv6-icmp 58 IPv6-ICMP
		assert.Equal(t, Protocol{Line: 38, Name: "ipv6-icmp", Number: 58, Aliases: []string{"IPv6-ICMP"}}, byName["ipv6-icmp"])
		assert.Equal(t, int64(0), byName["ip"].Number)
		// getent protocols mptcp: mptcp 262 MPTCP
		assert.Equal(t, int64(262), byName["mptcp"].Number)
	})

	// Synthetic: lines the resolver skips.
	t.Run("skipped", func(t *testing.T) {
		protocols, err := ParseProtocols(strings.NewReader("tcp 6 TCP\nneg -1 NEG\nword x\nlonely\n"))
		require.NoError(t, err)
		assert.Equal(t, []Protocol{{Line: 1, Name: "tcp", Number: 6, Aliases: []string{"TCP"}}}, protocols)
	})
}

func TestParseResolvConf(t *testing.T) {
	// Measured: /etc/resolv.conf Docker Engine writes into an alpine:3.20
	// container, 2026-12-23.
	t.Run("docker", func(t *testing.T) {
		rc, err := ParseResolvConf(open(t, "docker.resolv.conf"))
		require.NoError(t, err)
		assert.Equal(t, &ResolvConf{
			Nameservers:   []string{"203.0.113.53", "10.255.255.53"},
			SearchDomains: []string{},
			Options:       map[string]string{"timeout": "2", "attempts": "3"},
			Sortlist:      []string{},
		}, rc)
	})

	// Synthetic: resolv.conf(5) rules no target showed: search and domain
	// replace each other and the last wins, domain takes one name, options
	// accumulate, `;` starts a comment. glibc and musl match a keyword only at the
	// start of the line and skip a nameserver that is no address.
	t.Run("rules", func(t *testing.T) {
		rc, err := ParseResolvConf(strings.NewReader(strings.Join([]string{
			"; comment",
			"# comment",
			"search a.example b.example",
			"nameserver 127.0.0.53",
			"domain corp.example extra",
			"options ndots:5 rotate",
			"options ndots:2 edns0",
			"nameserver fe80::1%eth0",
			"sortlist 130.155.160.0/255.255.240.0 130.155.0.0",
			"unknown keyword",
			"nameserver",
			"nameserver dns.example",
			"  nameserver 192.0.2.1",
			"\tsearch indented.example",
			" # comment",
		}, "\n")))
		require.NoError(t, err)
		assert.Equal(t, &ResolvConf{
			Nameservers:   []string{"127.0.0.53", "fe80::1%eth0"},
			SearchDomains: []string{"corp.example"},
			Options:       map[string]string{"ndots": "2", "rotate": "", "edns0": ""},
			Sortlist:      []string{"130.155.160.0/255.255.240.0", "130.155.0.0"},
		}, rc)

		rc, err = ParseResolvConf(strings.NewReader("domain corp.example\nsearch a.example b.example\n"))
		require.NoError(t, err)
		assert.Equal(t, []string{"a.example", "b.example"}, rc.SearchDomains)
	})
}
