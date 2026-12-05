// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

func TestParseLinuxProcNetIPv4(t *testing.T) {
	fi, err := os.Open("./ports/testdata/tcp4.txt")
	require.NoError(t, err)
	defer fi.Close()

	scanner := bufio.NewScanner(fi)
	scanner.Scan()
	line := scanner.Text()
	port, err := parseProcNetLine(line)
	require.NoError(t, err)
	require.Nil(t, port)

	scanner.Scan()
	line = scanner.Text()
	port, err = parseProcNetLine(line)
	require.NoError(t, err)
	require.NotNil(t, port)

	assert.Equal(t, int64(53), (*port).Port)
	assert.Equal(t, "127.0.0.53", port.Address)
	assert.Equal(t, int64(0), port.RemotePort)
	assert.Equal(t, "0.0.0.0", port.RemoteAddress)

	scanner.Scan()
	scanner.Scan()
	line = scanner.Text()
	port, err = parseProcNetLine(line)
	require.NoError(t, err)
	require.NotNil(t, port)

	assert.Equal(t, int64(37200), (*port).Port)
	assert.Equal(t, "10.0.2.15", port.Address)
	assert.Equal(t, int64(80), port.RemotePort)
	assert.Equal(t, "185.125.190.36", port.RemoteAddress)
}

func TestParseLinuxProcNetIPv6(t *testing.T) {
	fi, err := os.Open("./ports/testdata/tcp6.txt")
	require.NoError(t, err)
	defer fi.Close()

	scanner := bufio.NewScanner(fi)
	scanner.Scan()
	line := scanner.Text()
	port, err := parseProcNetLine(line)
	require.NoError(t, err)
	require.Nil(t, port)

	scanner.Scan()
	line = scanner.Text()
	port, err = parseProcNetLine(line)
	require.NoError(t, err)
	require.NotNil(t, port)

	assert.Equal(t, int64(22), (*port).Port)
	assert.Equal(t, "[::]", port.Address)
	assert.Equal(t, int64(0), port.RemotePort)
	assert.Equal(t, "[::]", port.RemoteAddress)

	// third line tests little-to-big endian
	// reading the hex ipv6 address 00000000000000000000000001000000
	// to be [::1]
	scanner.Scan()
	line = scanner.Text()
	port, err = parseProcNetLine(line)
	require.NoError(t, err)
	require.NotNil(t, port)

	assert.Equal(t, int64(631), (*port).Port)
	assert.Equal(t, "[::1]", port.Address)
	assert.Equal(t, int64(0), port.RemotePort)
	assert.Equal(t, "[::]", port.RemoteAddress)
}

// AIX netstat reports states in its own spelling; they have to land on the same
// vocabulary the other platforms use, or `ports.listening` (which filters on
// state == "listen") would silently return nothing on AIX.
func TestAixPortState(t *testing.T) {
	assert.Equal(t, "listen", aixPortState("LISTEN"))
	assert.Equal(t, "established", aixPortState("ESTABLISHED"))
	assert.Equal(t, "time wait", aixPortState("TIME_WAIT"))
	assert.Equal(t, "close wait", aixPortState("CLOSE_WAIT"))
	assert.Equal(t, "syn recv", aixPortState("SYN_RCVD"))
	assert.Equal(t, "syn recv", aixPortState("SYN_RECEIVED"))
	assert.Equal(t, "fin wait1", aixPortState("FIN_WAIT_1"))
	assert.Equal(t, "fin wait2", aixPortState("FIN_WAIT_2"))
	assert.Equal(t, "last ack", aixPortState("LAST_ACK"))
	assert.Equal(t, "closing", aixPortState("CLOSING"))
	assert.Equal(t, "close", aixPortState("CLOSED"))

	// UDP has no state on AIX; that must stay empty rather than become a state.
	assert.Equal(t, "", aixPortState(""))

	// Anything else is reported honestly as unknown, never guessed into a
	// canonical state.
	assert.Equal(t, "unknown", aixPortState("IDLE"))
	assert.Equal(t, "unknown", aixPortState("BOGUS"))
}

// Every mapped state must be a value the shared TCP_STATES table defines, so the
// two cannot drift apart.
func TestAixPortStatesAreCanonical(t *testing.T) {
	canonical := map[string]bool{}
	for _, v := range TCP_STATES {
		canonical[v] = true
	}
	for aix, mapped := range aixTcpStates {
		assert.True(t, canonical[mapped],
			"AIX state %q maps to %q which is not in TCP_STATES", aix, mapped)
	}
}

// A wildcard bind is reachable from the network. It used to be rewritten to
// loopback, which reported every exposed listener as local-only and quietly
// passed any check looking for internet-facing ports.
func TestExpandWildcardAddress(t *testing.T) {
	for _, tt := range []struct {
		address  string
		protocol string
		want     string
	}{
		{"*", "tcp4", "0.0.0.0"},
		{"*", "udp4", "0.0.0.0"},
		{"*", "tcp6", "::"},
		{"*", "udp6", "::"},
		// concrete binds are passed through untouched
		{"127.0.0.1", "tcp4", "127.0.0.1"},
		{"::1", "tcp6", "::1"},
		{"172.16.1.129", "tcp4", "172.16.1.129"},
		{"", "tcp4", ""},
	} {
		t.Run(tt.protocol+"/"+tt.address, func(t *testing.T) {
			assert.Equal(t, tt.want, expandWildcardAddress(tt.address, tt.protocol))
		})
	}
}

func TestFreebsdPortState(t *testing.T) {
	// mapped onto the same vocabulary the other platforms use
	assert.Equal(t, "listen", freebsdPortState("LISTEN", "tcp4", ""))
	assert.Equal(t, "established", freebsdPortState("ESTABLISHED", "tcp4", "10.0.0.1"))
	assert.Equal(t, "time wait", freebsdPortState("TIME_WAIT", "tcp4", "10.0.0.1"))
	assert.Equal(t, "close wait", freebsdPortState("CLOSE_WAIT", "tcp6", "::1"))

	// sockstat gives udp no state; it reads as Linux reports the same socket
	// in /proc/net/udp: unconnected is "close", connected is "established"
	assert.Equal(t, "close", freebsdPortState("", "udp4", ""))
	assert.Equal(t, "close", freebsdPortState("", "udp6", ""))
	assert.Equal(t, "established", freebsdPortState("", "udp4", "10.0.0.53"))

	// a tcp row without state (sockstat without -s) stays empty rather than
	// having one guessed
	assert.Equal(t, "", freebsdPortState("", "tcp4", ""))

	// a state FreeBSD adds later must stay visible rather than read as "no
	// state", which is what a bare map lookup would have produced
	assert.Equal(t, "SOME_FUTURE_STATE", freebsdPortState("SOME_FUTURE_STATE", "tcp4", ""))
}

// A socket owned by a uid with no passwd entry leaves port.user null instead
// of failing the whole port list.
func TestParseProcNet_UnknownUid(t *testing.T) {
	fixturePath, err := filepath.Abs("testdata/port_unknown_uid.toml")
	require.NoError(t, err)
	asset := &inventory.Asset{
		Platform: &inventory.Platform{Name: "ubuntu", Family: []string{"linux", "unix"}},
	}
	conn, err := mock.New(0, asset, mock.WithPath(fixturePath))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	root, err := CreateResource(runtime, "user", map[string]*llx.RawData{
		"name": llx.StringData("root"),
		"uid":  llx.IntData(0),
	})
	require.NoError(t, err)
	raw, err := CreateResource(runtime, "ports", map[string]*llx.RawData{})
	require.NoError(t, err)

	ports, err := raw.(*mqlPorts).parseProcNet("/proc/net/tcp", "tcp4",
		map[int64]*mqlUser{0: root.(*mqlUser)})
	require.NoError(t, err, "an unknown uid must not fail the port list")
	require.Len(t, ports, 2)

	known := ports[0].(*mqlPort)
	assert.Equal(t, int64(53), known.Port.Data)
	require.NotNil(t, known.User.Data)
	assert.Equal(t, "root", known.User.Data.Name.Data)

	unknown := ports[1].(*mqlPort)
	assert.Equal(t, int64(8765), unknown.Port.Data)
	assert.Nil(t, unknown.User.Data, "port.user should be null for an unknown uid")
}

// Windows reports TCP connections and UDP endpoints together. A UDP endpoint
// reads like an unconnected Linux UDP socket: state "close" and no peer.
func TestParseWindowsPorts(t *testing.T) {
	asset := &inventory.Asset{
		Platform: &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}},
	}
	conn, err := mock.New(0, asset, mock.WithData(&mock.TomlData{}))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	raw, err := CreateResource(runtime, "ports", map[string]*llx.RawData{})
	require.NoError(t, err)

	f, err := os.Open("ports/testdata/windows_connections.json")
	require.NoError(t, err)
	defer f.Close()
	list, err := raw.(*mqlPorts).parseWindowsPorts(f, map[int64]*mqlProcess{})
	require.NoError(t, err)
	require.Len(t, list, 4)

	type row struct {
		protocol, address, state, remoteAddress string
		port, remotePort                        int64
	}
	var got []row
	for _, x := range list {
		p := x.(*mqlPort)
		assert.True(t, p.Process.IsNull(), "no owning process is known, so process is null")
		got = append(got, row{p.Protocol.Data, p.Address.Data, p.State.Data, p.RemoteAddress.Data, p.Port.Data, p.RemotePort.Data})
	}
	assert.Equal(t, []row{
		{"tcp4", "0.0.0.0", "listen", "0.0.0.0", 22, 0},
		{"tcp4", "127.0.0.1", "bound", "0.0.0.0", 47123, 0},
		{"udp6", "[::]", "close", "", 61627, 0},
		{"udp4", "0.0.0.0", "close", "", 123, 0},
	}, got)
}

func TestTlsDialTarget(t *testing.T) {
	tests := []struct {
		name      string
		address   string
		proto     string
		wantHost  string
		wantProto string
	}{
		// Measured: debian 12 container on Docker Desktop, openssl s_server -6
		// on port 8443; /proc/net/tcp6 lists the listener and port.address
		// reads "[::]", 2026-12-04.
		{"linux tcp6 wildcard", "[::]", "tcp6", "::1", "tcp6"},
		// Synthetic: the shapes below come from the parsers in port.go and
		// ports/; no target showed them in this change.
		{"bracketed loopback", "[::1]", "tcp6", "::1", "tcp6"},
		{"bracketed link-local with zone", "[fe80::1%eth0]", "tcp6", "fe80::1%eth0", "tcp6"},
		{"bare link-local with zone (lsof, sockstat)", "fe80::1%lo0", "tcp6", "fe80::1%lo0", "tcp6"},
		{"bare wildcard (lsof, sockstat)", "::", "tcp6", "::1", "tcp6"},
		{"bracketed global address", "[2001:db8::15]", "tcp6", "2001:db8::15", "tcp6"},
		{"ipv4-mapped", "::ffff:127.0.0.1", "tcp6", "127.0.0.1", "tcp4"},
		{"bracketed ipv4-mapped (/proc/net/tcp6)", "[::ffff:10.0.0.5]", "tcp6", "10.0.0.5", "tcp4"},
		{"ipv4-mapped wildcard", "[::ffff:0.0.0.0]", "tcp6", "127.0.0.1", "tcp4"},
		{"ipv4 wildcard", "0.0.0.0", "tcp4", "127.0.0.1", "tcp4"},
		{"ipv4 wildcard on a tcp6 socket", "0.0.0.0", "tcp6", "::1", "tcp6"},
		{"no address", "", "tcp4", "127.0.0.1", "tcp4"},
		{"no address on a tcp6 socket", "", "tcp6", "::1", "tcp6"},
		{"ipv4 loopback", "127.0.0.1", "tcp4", "127.0.0.1", "tcp4"},
		{"ipv4 address", "10.1.2.3", "tcp4", "10.1.2.3", "tcp4"},
		{"not an address", "localhost", "tcp4", "localhost", "tcp4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, proto := tlsDialTarget(tt.address, tt.proto)
			assert.Equal(t, tt.wantHost, host)
			assert.Equal(t, tt.wantProto, proto)

			// the dial address the network provider builds from the socket
			// must split back into the same host
			dialHost, _, err := net.SplitHostPort(net.JoinHostPort(host, "8443"))
			require.NoError(t, err)
			assert.Equal(t, host, dialHost)
			if ip, err := netip.ParseAddr(host); err == nil {
				_, err := net.ResolveTCPAddr(proto, net.JoinHostPort(ip.String(), "8443"))
				assert.NoError(t, err)
			}
		})
	}
}

// Over SSH or WinRM the TLS connection is made from the scanner, so a
// listener on the target is dialed at the address the target was reached at,
// never at the scanner's own loopback.
func TestRemoteTLSDialTarget(t *testing.T) {
	tests := []struct {
		name      string
		address   string
		proto     string
		host      string
		wantHost  string
		wantProto string
		wantErr   bool
	}{
		// Measured: SLES 16.1 and SLES 12 SP5 (EC2), openssl s_server on
		// [::]:8443, scanned over SSH from macOS; port.address reads "[::]"
		// and port.tls dialed the scanner's ::1, 2026-12-05. The host is an
		// RFC 5737 stand-in for the public address used.
		{"tcp6 wildcard at an ipv4 host", "[::]", "tcp6", "192.0.2.10", "192.0.2.10", "tcp4", false},
		// Synthetic: the shapes below come from the parsers in port.go; no
		// target showed them in this change.
		{"ipv4 wildcard", "0.0.0.0", "tcp4", "192.0.2.10", "192.0.2.10", "tcp4", false},
		{"no address", "", "tcp4", "192.0.2.10", "192.0.2.10", "tcp4", false},
		{"ipv4 wildcard at an ipv6 host", "0.0.0.0", "tcp4", "2001:db8::10", "2001:db8::10", "tcp6", false},
		{"wildcard at a hostname", "[::]", "tcp6", "web.example.com", "web.example.com", "tcp", false},
		{"specific address of the target", "10.0.0.5", "tcp4", "192.0.2.10", "192.0.2.10", "tcp4", false},
		{"ipv4-mapped host", "[::]", "tcp6", "::ffff:192.0.2.10", "192.0.2.10", "tcp4", false},
		{"ipv4 loopback listener", "127.0.0.1", "tcp4", "192.0.2.10", "", "", true},
		{"ipv6 loopback listener", "[::1]", "tcp6", "192.0.2.10", "", "", true},
		{"ipv4-mapped loopback listener", "[::ffff:127.0.0.1]", "tcp6", "192.0.2.10", "", "", true},
		// scanning the scanning machine itself over SSH: its loopback is the target's
		{"loopback host", "[::]", "tcp6", "127.0.0.1", "::1", "tcp6", false},
		{"localhost", "127.0.0.1", "tcp4", "localhost", "127.0.0.1", "tcp4", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, proto, err := remoteTLSDialTarget(tt.address, tt.proto, tt.host)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantHost, host)
			assert.Equal(t, tt.wantProto, proto)
		})
	}
}

func TestIsListeningPort(t *testing.T) {
	// Measured: Debian 13 container, /proc/net/udp and /proc/net/udp6 with
	// rpcbind on 0.0.0.0:111, snmpd on 127.0.0.1:161 and chronyd on
	// 127.0.0.1:323; `ss -ulpn` lists all six as UNCONN, 2026-12-04.
	measured := []struct{ protocol, line string }{
		{"udp4", " 3147: 00000000:006F 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 192448 2 ffff0000cf52b9c0 0        "},
		{"udp4", " 3197: 0100007F:00A1 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 207934 2 ffff000119a7b9c0 0        "},
		{"udp4", " 3359: 0100007F:0143 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 206977 2 ffff0000c97cb480 0        "},
		{"udp6", " 3147: 00000000000000000000000000000000:006F 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 201302 2 ffff0000c72a9700 0"},
		{"udp6", " 3197: 00000000000000000000000001000000:00A1 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 207935 2 ffff00014ef878c0 0"},
		{"udp6", " 3359: 00000000000000000000000001000000:0143 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 206978 2 ffff0001f190dc00 0"},
	}
	for _, m := range measured {
		port, err := parseProcNetLine(m.line)
		require.NoError(t, err)
		require.NotNil(t, port)
		assert.True(t, isListeningPort(m.protocol, port.State, port.RemoteAddress, port.RemotePort), m.line)
	}

	tests := []struct {
		name          string
		protocol      string
		state         string
		remoteAddress string
		remotePort    int64
		want          bool
	}{
		// Synthetic: the shapes below come from the parsers in port.go and
		// ports/; no target showed them in this change.
		{"tcp listener", "tcp4", "listen", "0.0.0.0", 0, true},
		{"tcp6 listener", "tcp6", "listen", "[::]", 0, true},
		{"tcp bound, not listening", "tcp4", "close", "0.0.0.0", 0, false},
		{"tcp established", "tcp4", "established", "10.0.0.5", 443, false},
		{"connected udp (Linux)", "udp4", "established", "10.0.0.53", 53, false},
		{"connected udp6 (Linux)", "udp6", "established", "[2001:db8::53]", 53, false},
		{"unconnected udp (Windows, FreeBSD)", "udp4", "close", "", 0, true},
		{"unconnected udp (macOS lsof)", "udp4", "unknown", "", 0, true},
		{"unconnected udp (AIX)", "udp6", "", "[::]", 0, true},
		{"unconnected udp, bare ::", "udp6", "close", "::", 0, true},
		{"udp with a remote port only", "udp4", "close", "0.0.0.0", 53, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isListeningPort(tc.protocol, tc.state, tc.remoteAddress, tc.remotePort))
		})
	}
}
