// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/lsof"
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
		assert.True(t, isListeningPort(m.protocol, port.State, port.Port, port.RemoteAddress, port.RemotePort), m.line)
	}

	tests := []struct {
		name          string
		protocol      string
		state         string
		port          int64
		remoteAddress string
		remotePort    int64
		want          bool
	}{
		// Synthetic: the shapes below come from the parsers in port.go and
		// ports/; no target showed them in this change.
		{"tcp listener", "tcp4", "listen", 22, "0.0.0.0", 0, true},
		{"tcp6 listener", "tcp6", "listen", 22, "[::]", 0, true},
		{"tcp bound, not listening", "tcp4", "close", 22, "0.0.0.0", 0, false},
		{"tcp established", "tcp4", "established", 50000, "10.0.0.5", 443, false},
		{"connected udp (Linux)", "udp4", "established", 50000, "10.0.0.53", 53, false},
		{"connected udp6 (Linux)", "udp6", "established", 50000, "[2001:db8::53]", 53, false},
		{"unconnected udp (Windows, FreeBSD)", "udp4", "close", 5353, "", 0, true},
		{"unconnected udp (AIX)", "udp6", "", 5353, "[::]", 0, true},
		{"unconnected udp, bare ::", "udp6", "close", 5353, "::", 0, true},
		{"udp with a remote port only", "udp4", "close", 5353, "0.0.0.0", 53, false},
		// Measured: macOS 27.2, lsof prints an unbound udp socket as "*:*".
		{"udp bound to no port (macOS lsof)", "udp4", "close", 0, "*", 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isListeningPort(tc.protocol, tc.state, tc.port, tc.remoteAddress, tc.remotePort))
		})
	}
}

// Measured: macOS 27.2 VM, `sudo lsof -nP -i -F`, 2026-12-05; two processes
// with connections to public addresses were cut. `netstat -anv` on the same
// host listed 14 tcp sockets in LISTEN and 8 udp sockets bound to a port.
// launchd held *:22, *:5900, *:137 and *:138 in two descriptors each, nginx
// and httpd workers held their parent's listener, and lsof printed five udp
// sockets bound to no port as "*:*".
func TestMacosSockets(t *testing.T) {
	f, err := os.Open("ports/testdata/macos27_lsof_i.txt")
	require.NoError(t, err)
	defer f.Close()
	procs, err := lsof.Parse(f)
	require.NoError(t, err)

	sockets, err := macosSockets(procs)
	require.NoError(t, err)

	var listening []macosSocket
	for _, s := range sockets {
		if isListeningPort(s.protocol, s.state, s.port, s.remoteAddress, s.remotePort) {
			listening = append(listening, s)
		}
	}
	var tcp, udp int
	ssh := 0
	for _, s := range listening {
		assert.NotZero(t, s.port, "%+v", s)
		if strings.HasPrefix(s.protocol, "tcp") {
			tcp++
		} else {
			udp++
		}
		if s.port == 22 {
			ssh++
		}
	}
	assert.Equal(t, 14, tcp)
	assert.Equal(t, 8, udp)
	assert.Equal(t, 2, ssh)

	var httpd []macosSocket
	for _, s := range sockets {
		if s.protocol == "tcp6" && s.port == 8080 {
			httpd = append(httpd, s)
		}
		if s.protocol == "udp4" && s.port == 137 {
			assert.Equal(t, "close", s.state)
			assert.Equal(t, int64(1), s.pid)
			assert.Equal(t, "0.0.0.0", s.address)
		}
	}
	require.Len(t, httpd, 1)
	assert.Equal(t, int64(3247), httpd[0].pid, "first process holding the socket")
	assert.Equal(t, int64(501), httpd[0].uid)
	assert.Equal(t, "listen", httpd[0].state)
}

func TestMacosPortState(t *testing.T) {
	tests := []struct {
		name          string
		fd            lsof.FileDescriptor
		protocol      string
		remoteAddress string
		remotePort    int64
		want          string
	}{
		// Measured: macOS 27.2 lsof shapes.
		{"tcp listen", lsof.FileDescriptor{TcpConnectionState: "LISTEN"}, "tcp4", "", 0, "listen"},
		{"udp bound", lsof.FileDescriptor{}, "udp4", "", 0, "close"},
		{"udp unbound", lsof.FileDescriptor{}, "udp6", "*", 0, "close"},
		// Synthetic: a connected udp socket ("local->remote"); no target showed this.
		{"udp connected", lsof.FileDescriptor{}, "udp4", "10.0.0.53", 53, "established"},
		// Synthetic: a tcp file without a state field.
		{"tcp without state", lsof.FileDescriptor{}, "tcp4", "", 0, "unknown"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, macosPortState(tt.fd, tt.protocol, tt.remoteAddress, tt.remotePort), tt.name)
	}
}

func TestCurrentUID(t *testing.T) {
	newConn := func(cmds map[string]*mock.Command) *mock.Connection {
		conn, err := mock.New(0, &inventory.Asset{
			Platform: &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}},
		}, mock.WithData(&mock.TomlData{Commands: cmds}))
		require.NoError(t, err)
		return conn
	}

	uid, ok := currentUID(newConn(map[string]*mock.Command{"id -u": {Stdout: "501\n"}}))
	assert.True(t, ok)
	assert.Equal(t, int64(501), uid)

	uid, ok = currentUID(newConn(map[string]*mock.Command{"id -u": {Stdout: "0\n"}}))
	assert.True(t, ok)
	assert.Equal(t, int64(0), uid)

	// Synthetic: id fails or prints something else; the uid is unknown.
	_, ok = currentUID(newConn(map[string]*mock.Command{"id -u": {ExitStatus: 1, Stderr: "id: not found"}}))
	assert.False(t, ok)
	_, ok = currentUID(newConn(map[string]*mock.Command{"id -u": {Stdout: "uid=501"}}))
	assert.False(t, ok)
}

// Measured: macOS 27.2 VM, `netstat -anv` run as a non-root admin user on the
// same host and day as macos27_lsof_i.txt (internet section; connections to
// public addresses cut, one TIME_WAIT peer replaced with 203.0.113.34). It
// lists the same 14 tcp listeners and 8 bound udp sockets as root lsof,
// including launchd's *:22, which non-root lsof leaves out.
func TestParseMacosNetstat(t *testing.T) {
	f, err := os.Open("ports/testdata/macos27_netstat_anv.txt")
	require.NoError(t, err)
	defer f.Close()

	sockets, err := parseMacosNetstat(f)
	require.NoError(t, err)
	require.Len(t, sockets, 31)

	var tcp, udp int
	for _, s := range sockets {
		if !isListeningPort(s.protocol, s.state, s.port, s.remoteAddress, s.remotePort) {
			continue
		}
		if strings.HasPrefix(s.protocol, "tcp") {
			tcp++
		} else {
			udp++
		}
	}
	assert.Equal(t, 14, tcp)
	assert.Equal(t, 8, udp)

	assert.Equal(t, macosSocket{pid: 1, protocol: "tcp4", address: "0.0.0.0", port: 22, state: "listen"}, sockets[14])
	assert.Equal(t, macosSocket{pid: 1, protocol: "tcp6", address: "::", port: 22, state: "listen"}, sockets[15])
	assert.Equal(t, macosSocket{pid: 3317, protocol: "tcp6", address: "::", port: 8080, state: "listen"}, sockets[8])
	assert.Equal(t, macosSocket{pid: 3329, protocol: "tcp6", address: "::1", port: 5432, state: "listen"}, sockets[6])
	assert.Equal(t, macosSocket{
		pid: 3876, protocol: "tcp4", address: "192.168.64.150", port: 22,
		remoteAddress: "192.168.64.1", remotePort: 55934, state: "established",
	}, sockets[0])
	// a socket in TIME_WAIT outlived its process: the name is empty
	assert.Equal(t, macosSocket{
		pid: 4264, protocol: "tcp4", address: "192.168.64.150", port: 49306,
		remoteAddress: "203.0.113.34", remotePort: 443, state: "time wait",
	}, sockets[16])
	assert.Equal(t, macosSocket{pid: 397, protocol: "udp4", address: "0.0.0.0", state: "close"}, sockets[21])
	assert.Equal(t, macosSocket{pid: 399, protocol: "udp6", address: "::", port: 61654, state: "close"}, sockets[24])
}

func TestParseMacosNetstatShapes(t *testing.T) {
	header := "Active Internet connections (including servers)\n" +
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs\n"

	// Synthetic: a process name with a space; no target showed one on a socket.
	sockets, err := parseMacosNetstat(strings.NewReader(header +
		"tcp4       0      0  *.7000                 *.*                    LISTEN                 0            0  131072  131072     Control Centre:612   00100 00000006 0000000000001a74 00000000 00000800      1      0 000000\n"))
	require.NoError(t, err)
	require.Len(t, sockets, 1)
	assert.Equal(t, int64(612), sockets[0].pid)
	assert.Equal(t, int64(7000), sockets[0].port)

	// Synthetic: a netstat without the process:pid column cannot name the
	// owners; no target showed this.
	_, err = parseMacosNetstat(strings.NewReader("Active Internet connections (including servers)\n" +
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n" +
		"tcp4       0      0  *.22                   *.*                    LISTEN\n"))
	assert.ErrorIs(t, err, errNetstatNoProcess)

	// Measured: macOS 27.2.1 laptop, `netstat -anv -p tcp` as a non-root
	// admin printed nothing and exited 0 while the host had 226 sockets.
	_, err = parseMacosNetstat(strings.NewReader(""))
	assert.ErrorIs(t, err, errNetstatNoProcess)

	// Synthetic: a cut line is an error, not a dropped socket.
	_, err = parseMacosNetstat(strings.NewReader(header +
		"tcp4       0      0  *.22                   *.*                    LISTEN                 0\n"))
	assert.Error(t, err)
}

func TestSplitNetstatAddress(t *testing.T) {
	tests := []struct {
		in   string
		host string
		port int64
	}{
		// Measured: macOS 27.2 netstat -anv.
		{"*.22", "*", 22},
		{"*.*", "*", 0},
		{"127.0.0.1.5432", "127.0.0.1", 5432},
		{"::1.5432", "::1", 5432},
		{"192.168.64.150.22", "192.168.64.150", 22},
		// Synthetic: a link-local address with a zone.
		{"fe80::1%lo0.123", "fe80::1%lo0", 123},
	}
	for _, tt := range tests {
		host, port, err := splitNetstatAddress(tt.in)
		require.NoError(t, err, tt.in)
		assert.Equal(t, tt.host, host, tt.in)
		assert.Equal(t, tt.port, port, tt.in)
	}
	_, _, err := splitNetstatAddress("22")
	assert.Error(t, err)
}

func TestMacosSocketsFor(t *testing.T) {
	lsofOut, err := os.ReadFile("ports/testdata/macos27_lsof_i.txt")
	require.NoError(t, err)
	netstatOut, err := os.ReadFile("ports/testdata/macos27_netstat_anv.txt")
	require.NoError(t, err)
	oldNetstat := "Active Internet connections (including servers)\n" +
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n" +
		"tcp4       0      0  *.22                   *.*                    LISTEN\n"
	// non-root lsof lists the caller's own sockets only
	ownLsof := "p3538\ng3124\nR1\ncPython\nu501\nLadmin\nf3\nau\ntIPv4\nd0x4c0a8bb2b980b137\nPTCP\nn127.0.0.1:18080\nTST=LISTEN\n"

	newConn := func(uid string, tcp string) *mock.Connection {
		conn, err := mock.New(0, &inventory.Asset{
			Platform: &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}},
		}, mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{
			"id -u":               {Stdout: uid + "\n"},
			"netstat -anv -p tcp": {Stdout: tcp},
			"netstat -anv -p udp": {Stdout: strings.Join(strings.SplitN(string(netstatOut), "\n", 3)[:2], "\n") + "\n"},
			"ps -axo pid=,uid=":   {Stdout: "    1     0\n 3317   501\n"},
			"lsof -nP -i -F":      {Stdout: map[bool]string{true: string(lsofOut), false: ownLsof}[uid == "0"]},
		}}))
		require.NoError(t, err)
		return conn
	}
	listening := func(sockets []macosSocket) (n int) {
		for _, s := range sockets {
			if isListeningPort(s.protocol, s.state, s.port, s.remoteAddress, s.remotePort) {
				n++
			}
		}
		return n
	}

	// root reads lsof
	sockets, err := macosSocketsFor(newConn("0", string(netstatOut)))
	require.NoError(t, err)
	assert.Equal(t, 22, listening(sockets))

	// non-root reads netstat, with the owner from ps
	sockets, err = macosSocketsFor(newConn("501", string(netstatOut)))
	require.NoError(t, err)
	assert.Equal(t, 22, listening(sockets), "the fixture holds the tcp and udp sections")
	for _, s := range sockets {
		switch s.pid {
		case 1:
			assert.Equal(t, int64(0), s.uid)
		case 3317:
			assert.Equal(t, int64(501), s.uid)
		case 3483:
			assert.Equal(t, int64(-1), s.uid, "pid not in the ps listing")
		}
	}

	// non-root, netstat without process:pid: v13 keeps the partial lsof list
	require.False(t, plugin.StructuredErrors())
	sockets, err = macosSocketsFor(newConn("501", oldNetstat))
	require.NoError(t, err)
	assert.Equal(t, 1, listening(sockets))

	t.Run("structured errors", func(t *testing.T) {
		was := plugin.StructuredErrors()
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		t.Cleanup(func() {
			if !was {
				plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
			}
		})
		_, err := macosSocketsFor(newConn("501", oldNetstat))
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))

		// root and netstat-with-pid are answers, not refusals
		_, err = macosSocketsFor(newConn("0", oldNetstat))
		require.NoError(t, err)
		_, err = macosSocketsFor(newConn("501", string(netstatOut)))
		require.NoError(t, err)
	})
}

func testPort(protocol string, state string, port int64) *mqlPort {
	return &mqlPort{
		Protocol: plugin.TValue[string]{Data: protocol, State: plugin.StateIsSet},
		State:    plugin.TValue[string]{Data: state, State: plugin.StateIsSet},
		Port:     plugin.TValue[int64]{Data: port, State: plugin.StateIsSet},
	}
}

// Synthetic: covers which ports the TLS prefetch probes; no target needed.
func TestTLSPrefetchTargets(t *testing.T) {
	a, b, other := testPort("tcp4", "listen", 443), testPort("tcp6", "listen", 8443), testPort("tcp4", "listen", 22)
	udp := testPort("udp4", "", 53)
	listed := &mqlPorts{Listening: plugin.TValue[[]any]{Data: []any{a, udp, b}, State: plugin.StateIsSet}}

	assert.Equal(t, []*mqlPort{a, b}, tlsPrefetchTargets(listed, b), "a UDP listener is not probed")
	assert.Nil(t, tlsPrefetchTargets(listed, other), "a port outside ports.listening starts no probes")
	assert.Nil(t, tlsPrefetchTargets(&mqlPorts{}, a), "listening never read")
	failed := &mqlPorts{Listening: plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull, Error: errors.New("denied")}}
	assert.Nil(t, tlsPrefetchTargets(failed, a))
}

// Synthetic: socket kinds from the AIX 7.1 to 7.3 netstat output reported in
// the issue (unbound "*.*" rows read as port 0, UDP sockets, outbound TCP
// connections) and from the other platforms' state vocabulary; no target was
// scanned for this test.
func TestAnswersTLS(t *testing.T) {
	tests := []struct {
		name     string
		protocol string
		state    string
		port     int64
		want     bool
	}{
		{"tcp4 listener", "tcp4", "listen", 443, true},
		{"tcp6 listener", "tcp6", "listen", 8443, true},
		{"tcp listener without family", "tcp", "listen", 22, true},
		{"unbound tcp socket on port 0", "tcp4", "close", 0, false},
		{"listen state on port 0", "tcp4", "listen", 0, false},
		{"outbound connection", "tcp4", "established", 51234, false},
		{"accepted connection on a listening port", "tcp6", "established", 443, false},
		{"closing connection", "tcp4", "time wait", 443, false},
		{"udp socket bound to a port", "udp4", "", 53, false},
		{"udp socket in close state", "udp6", "close", 123, false},
		{"unbound udp socket", "udp4", "", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, answersTLS(tt.protocol, tt.state, tt.port))
		})
	}
}

// Synthetic: probes stay on the loopback only on a local scan.
func TestTLSPrefetchWorkers(t *testing.T) {
	assert.Equal(t, 64, tlsPrefetchWorkers(shared.Type_Local))
	assert.Equal(t, 16, tlsPrefetchWorkers(shared.Type_SSH))
	assert.Equal(t, 16, tlsPrefetchWorkers(shared.Type_Winrm))
}

// Synthetic: covers the worker pool; each probe stands in for a listener that
// never answers and holds its probe for the full deadline.
func TestPrefetchTLS(t *testing.T) {
	ports := make([]*mqlPort, 40)
	for i := range ports {
		ports[i] = &mqlPort{Port: plugin.TValue[int64]{Data: int64(i)}}
	}

	var mu sync.Mutex
	probed := map[int64]int{}
	running, peak := 0, 0
	probe := func(p *mqlPort) {
		mu.Lock()
		probed[p.Port.Data]++
		running++
		peak = max(peak, running)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
	}

	prefetchTLS(ports, 8, probe)

	assert.Len(t, probed, len(ports))
	for port, n := range probed {
		assert.Equal(t, 1, n, "port %d", port)
	}
	assert.Equal(t, 8, peak, "probes run in parallel, at most workers at a time")
}

// ports reads the sockets the processes listing leaves out, once, when it
// first maps a socket to its process. The fixtures are the dumps of a
// php:8.3-apache container (Debian 13.7), see TestProcessesListLeavesSocketsToPorts.
func TestPortsProcessesBySocketReadsSocketsOnDemand(t *testing.T) {
	base, err := mock.New(0, &inventory.Asset{})
	require.NoError(t, err)
	procDump, err := os.ReadFile("./processes/testdata/procdump-php83-apache-debian13.bin")
	require.NoError(t, err)
	sockDump, err := os.ReadFile("./processes/testdata/sockdump-php83-apache-debian13.txt")
	require.NoError(t, err)
	conn := &procCmdConn{Connection: base, procDump: string(procDump), sockDump: string(sockDump)}
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	ports := &mqlPorts{MqlRuntime: runtime}

	bySocket, err := ports.processesBySocket()
	require.NoError(t, err)
	require.Len(t, bySocket, 1)
	assert.Equal(t, int64(1), bySocket[1424795].Pid.Data)
	require.Len(t, conn.commands, 2, "one command lists the processes, one reads their sockets")
	assert.Contains(t, conn.commands[1], "ls -l")

	_, err = ports.processesBySocket()
	require.NoError(t, err)
	assert.Len(t, conn.commands, 2, "and only once")
}
