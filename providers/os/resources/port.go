// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/lsof"
	"go.mondoo.com/mql/providers/os/resources/ports"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	processmgr "go.mondoo.com/mql/providers/os/resources/processes"
)

type mqlPortsInternal struct {
	processes2ports plugin.TValue[map[int64]*mqlProcess]
	lock            sync.Mutex
	tlsPrefetch     sync.Once
}

func (p *mqlPorts) list() ([]any, error) {
	conn := p.MqlRuntime.Connection.(shared.Connection)
	pf := conn.Asset().Platform

	switch {
	// Solaris has no /proc/net/tcp; it lists its sockets with netstat.
	case pf.Name == "solaris":
		return p.listSolaris()
	case pf.IsFamily("linux"):
		return p.listLinux()
	case pf.IsFamily("windows"):
		return p.listWindows()

	case pf.Name == "freebsd":
		// sockstat ships in the FreeBSD base system. lsof does not, and when it
		// is absent the lsof path returns an empty list rather than an error,
		// so a host with listening sockets reported none at all.
		return p.listFreebsd()

	case pf.IsFamily("darwin"):
		return p.listMacos()

	case pf.Name == "aix":
		// AIX has neither /proc/net/tcp nor a bundled lsof, so netstat is the
		// only source that is always present.
		return p.listAix()
	default:
		return nil, errors.New("could not detect suitable ports manager for platform: " + pf.Name)
	}
}

func (p *mqlPorts) listening() ([]any, error) {
	all := p.GetList()
	if all.Error != nil {
		return nil, all.Error
	}

	res := []any{}
	for i := range all.Data {
		cur := all.Data[i]
		port := cur.(*mqlPort)
		if isListeningPort(port.Protocol.Data, port.State.Data, port.Port.Data, port.RemoteAddress.Data, port.RemotePort.Data) {
			res = append(res, cur)
		}
	}

	return res, nil
}

// isListeningPort reports whether a socket accepts traffic from anyone: a TCP
// socket in the listen state, or a UDP socket bound to a port with no remote
// peer. UDP has no listen state; an unconnected socket receives datagrams from
// any sender, which is what `ss -ul` lists. Platforms spell "no peer"
// differently: Linux and AIX report the unspecified address with port 0, and
// Windows, FreeBSD, Solaris and macOS an empty address. A UDP socket with
// local port 0 is bound to no port and receives nothing (lsof prints it as
// "*:*").
func isListeningPort(protocol string, state string, port int64, remoteAddress string, remotePort int64) bool {
	if state == TCP_STATES[10] {
		return true
	}
	return strings.HasPrefix(protocol, "udp") && port != 0 && remotePort == 0 && isUnspecifiedAddress(remoteAddress)
}

// isUnspecifiedAddress reports whether an address names no host: empty, the
// "*" wildcard, or 0.0.0.0 or :: with or without brackets.
func isUnspecifiedAddress(address string) bool {
	address = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	if address == "" || address == "*" {
		return true
	}
	addr, err := netip.ParseAddr(address)
	return err == nil && addr.IsUnspecified()
}

// Linux Implementation

var reLinuxProcNet = regexp.MustCompile(
	"^\\s*\\d+: " +
		"([0-9A-F]+):([0-9A-F]+) " + // local_address
		"([0-9A-F]+):([0-9A-F]+) " + // rem_address
		"([0-9A-F]+) " + // state
		"[^ ]+:[^ ]+ " + // tx/rx
		"[^ ]+:[^ ]+ " + // tr/tm
		"[^ ]+\\s+" + // retrnsmt
		"(\\d+)\\s+" + // uid
		"\\d+\\s+" + // timeout
		"(\\d+)\\s+" + // inode
		"", // lots of other stuff if we want it...
)

var TCP_STATES = map[int64]string{
	1:  "established",
	2:  "syn sent",
	3:  "syn recv",
	4:  "fin wait1",
	5:  "fin wait2",
	6:  "time wait",
	7:  "close",
	8:  "close wait",
	9:  "last ack",
	10: "listen",
	11: "closing",
	12: "new syn recv",
}

func hex2ipv4(s string) (string, error) {
	a, err := strconv.ParseUint(s[0:2], 16, 0)
	if err != nil {
		return "", err
	}

	b, err := strconv.ParseUint(s[2:4], 16, 0)
	if err != nil {
		return "", err
	}

	c, err := strconv.ParseUint(s[4:6], 16, 0)
	if err != nil {
		return "", err
	}

	d, err := strconv.ParseUint(s[6:8], 16, 0)
	if err != nil {
		return "", err
	}

	return (strconv.FormatUint(d, 10) + "." +
		strconv.FormatUint(c, 10) + "." +
		strconv.FormatUint(b, 10) + "." +
		strconv.FormatUint(a, 10)), nil
}

func hex2ipv6(s string) (string, error) {
	networkEndian := ipv6EndianTranslation(s)
	ipBytes, err := hex.DecodeString(networkEndian)
	if err != nil {
		return "", err
	}

	var ipBytes16 [16]byte

	copy(ipBytes16[:], ipBytes)
	ip := netip.AddrFrom16(ipBytes16)

	if ip.Next().Is6() {
		// ipv6-friendly formatting with the [] brackets
		return fmt.Sprintf("[%s]", ip.String()), nil
	} else {
		return "", err
	}
}

func ipv6EndianTranslation(s string) string {
	var nativeEndianness binary.ByteOrder

	buf := [2]byte{}
	*(*uint16)(unsafe.Pointer(&buf[0])) = uint16(0xABCD)

	switch buf {
	case [2]byte{0xCD, 0xAB}:
		nativeEndianness = binary.LittleEndian
	case [2]byte{0xAB, 0xCD}:
		nativeEndianness = binary.BigEndian
	default:
		panic("neither little nor big endian detected...")
	}

	if nativeEndianness == binary.BigEndian {
		return s
	}

	if len(s) != 32 {
		// not an IPv6 address in hex format
		return ""
	}

	// read 8 bytes at a time and little-to-big byte swap
	// Ex: fe80:0000:0000:0000:5578:afa9:4caf:27a1 becomes
	//     0000:80fe:0000:0000:a9af:7855:a127:af4c
	swappedBytes := make([]byte, len(s))
	for i := 0; i < len(s); i += 8 {
		swappedBytes[i] = s[i+6]
		swappedBytes[i+1] = s[i+7]
		swappedBytes[i+2] = s[i+4]
		swappedBytes[i+3] = s[i+5]

		swappedBytes[i+4] = s[i+2]
		swappedBytes[i+5] = s[i+3]
		swappedBytes[i+6] = s[i+0]
		swappedBytes[i+7] = s[i+1]
	}

	return string(swappedBytes)
}

func (p *mqlPorts) users() (map[int64]*mqlUser, error) {
	obj, err := CreateResource(p.MqlRuntime, "users", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	users := obj.(*mqlUsers)

	err = users.refreshCache(nil)
	if err != nil {
		return nil, err
	}

	return users.usersByID, nil
}

func (p *mqlPorts) processesBySocket() (map[int64]*mqlProcess, error) {
	p.lock.Lock()
	defer p.lock.Unlock()

	if p.processes2ports.Error != nil {
		return nil, p.processes2ports.Error
	}
	if p.processes2ports.State&plugin.StateIsSet != 0 {
		return p.processes2ports.Data, nil
	}

	// Prerequisites: processes
	obj, err := CreateResource(p.MqlRuntime, "processes", map[string]*llx.RawData{})
	if err != nil {
		p.processes2ports = plugin.TValue[map[int64]*mqlProcess]{
			State: plugin.StateIsSet,
			Error: err,
		}
		return nil, err
	}
	processes := obj.(*mqlProcesses)

	bySocket, err := processes.bySocket()
	if err != nil {
		p.processes2ports = plugin.TValue[map[int64]*mqlProcess]{
			State: plugin.StateIsSet,
			Error: err,
		}
		return nil, err
	}

	p.processes2ports = plugin.TValue[map[int64]*mqlProcess]{
		Data:  bySocket,
		State: plugin.StateIsSet,
	}
	return bySocket, nil
}

// portUser is a port's user, or null when the socket's uid has no user entry,
// for example a systemd DynamicUser service or a deleted user. That leaves
// port.user null, as file.user does, instead of failing the whole port list.
func portUser(user *mqlUser) *llx.RawData {
	if user == nil {
		return llx.ResourceData(nil, "user")
	}
	return llx.ResourceData(user, "user")
}

// parseProcNet parses the proc filesystem
// See socket/address parsing: http://wiki.christophchamp.com/index.php?title=Unix_sockets
func (p *mqlPorts) parseProcNet(path string, protocol string, users map[int64]*mqlUser) ([]any, error) {
	conn := p.MqlRuntime.Connection.(shared.Connection)
	fs := conn.FileSystem()
	stat, err := fs.Stat(path)
	// if the file does not exist, we just return nil since no ports are open then
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("cannot access stat for "+path+": %v", err)
	}
	if stat.IsDir() {
		return nil, errors.New("something is wrong, looks like " + path + " is a folder")
	}

	fi, err := fs.Open(path)
	if err != nil {
		return nil, err
	}
	defer fi.Close()

	var res []any
	scanner := bufio.NewScanner(fi)
	for scanner.Scan() {
		line := scanner.Text()

		port, err := parseProcNetLine(line)
		if err != nil {
			return nil, fmt.Errorf("failed to parse proc net line: %v", err)
		}
		if port == nil {
			continue
		}

		obj, err := CreateResource(p.MqlRuntime, "port", map[string]*llx.RawData{
			"protocol":      llx.StringData(protocol),
			"port":          llx.IntData(port.Port),
			"address":       llx.StringData(port.Address),
			"user":          portUser(users[port.Uid]),
			"state":         llx.StringData(port.State),
			"remoteAddress": llx.StringData(port.RemoteAddress),
			"remotePort":    llx.IntData(port.RemotePort),
		})
		if err != nil {
			return nil, err
		}

		po := obj.(*mqlPort)
		po.inode = port.Inode

		res = append(res, obj)
	}

	return res, nil
}

type procNetPort struct {
	Address       string
	Port          int64
	RemoteAddress string
	RemotePort    int64
	State         string
	Uid           int64
	Inode         int64
}

func parseProcNetLine(line string) (*procNetPort, error) {
	m := reLinuxProcNet.FindStringSubmatch(line)
	port := &procNetPort{}
	if len(m) == 0 {
		return nil, nil
	}

	var address string
	var err error
	if len(m[1]) > 8 {
		address, err = hex2ipv6(m[1])
	} else {
		address, err = hex2ipv4(m[1])
	}
	if err != nil {
		return nil, errors.New("failed to parse port address: " + m[1])
	}
	port.Address = address

	localPort, err := strconv.ParseUint(m[2], 16, 64)
	if err != nil {
		return nil, errors.New("failed to parse port number: " + m[2])
	}
	port.Port = int64(localPort)

	var remoteAddress string
	if len(m[1]) > 8 {
		remoteAddress, err = hex2ipv6(m[3])
	} else {
		remoteAddress, err = hex2ipv4(m[3])
	}
	if err != nil {
		return nil, errors.New("failed to parse port address: " + m[3])
	}
	port.RemoteAddress = remoteAddress

	remotePort, err := strconv.ParseUint(m[4], 16, 64)
	if err != nil {
		return nil, errors.New("failed to parse port number: " + m[4])
	}
	port.RemotePort = int64(remotePort)

	stateNum, err := strconv.ParseInt(m[5], 16, 64)
	if err != nil {
		return nil, errors.New("failed to parse state number: " + m[5])
	}
	state, ok := TCP_STATES[stateNum]
	if !ok {
		state = "unknown"
	}
	port.State = state

	uid, err := strconv.ParseUint(m[6], 10, 64)
	if err != nil {
		return nil, errors.New("failed to parse port UID: " + m[6])
	}
	port.Uid = int64(uid)

	inode, err := strconv.ParseUint(m[7], 10, 64)
	if err != nil {
		return nil, errors.New("failed to parse port Inode: " + m[7])
	}
	port.Inode = int64(inode)

	return port, nil
}

func (p *mqlPorts) listLinux() ([]any, error) {
	users, err := p.users()
	if err != nil {
		return nil, err
	}

	// check if kernel supports /proc/net/tcp4

	var ports []any
	tcpPorts, err := p.parseProcNet("/proc/net/tcp", "tcp4", users)
	if err != nil {
		return nil, err
	}
	ports = append(ports, tcpPorts...)

	udpPorts, err := p.parseProcNet("/proc/net/udp", "udp4", users)
	if err != nil {
		return nil, err
	}
	ports = append(ports, udpPorts...)

	// check if kernel supports /proc/net/tcp6

	tcpPortsV6, err := p.parseProcNet("/proc/net/tcp6", "tcp6", users)
	if err != nil {
		return nil, err
	}
	ports = append(ports, tcpPortsV6...)

	udpPortsV6, err := p.parseProcNet("/proc/net/udp6", "udp6", users)
	if err != nil {
		return nil, err
	}
	ports = append(ports, udpPortsV6...)

	return ports, nil
}

func (p *mqlPorts) processesByPid() (map[int64]*mqlProcess, error) {
	// Prerequisites: processes
	obj, err := CreateResource(p.MqlRuntime, "processes", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	processes := obj.(*mqlProcesses)

	err = processes.refreshCache(nil)
	if err != nil {
		return nil, err
	}

	return processes.ByPID, nil
}

// Windows Implementation

func (p *mqlPorts) listWindows() ([]any, error) {
	processes, err := p.processesByPid()
	if err != nil {
		return nil, err
	}

	conn := p.MqlRuntime.Connection.(shared.Connection)
	if shared.WindowsNative(conn) {
		done := shared.NativeCall("ports")
		conns, err := ports.NativeWindowsConnections()
		done(err)
		if err == nil {
			return p.windowsPorts(conns, processes)
		}
		shared.NativeFallback("ports", err)
		log.Debug().Err(err).Msg("could not read the ports natively, falling back to PowerShell")
	}

	executedCmd, err := conn.RunCommand(powershell.Encode(windowsPortsScript))
	if err != nil {
		return nil, err
	}

	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to retrieve network connections: " + string(stderr))
	}

	list, err := p.parseWindowsPorts(executedCmd.Stdout, processes)
	if err != nil {
		return nil, err
	}

	return list, nil
}

// windowsPortsScript reads TCP connections and UDP endpoints in one PowerShell
// process. Only the fields parseWindowsPorts reads are projected: a bare
// `Get-NetTCPConnection | ConvertTo-Json` emits the full CIM object per
// connection (CimClass, CimInstanceProperties, and ~30 null fields), and on a
// busy host that large a read and unmarshal can stall the provider past its
// heartbeat (event_name="provider.crashed", resource=port). State is cast to
// int to match ports.WinPort.State however the enum serializes. The lists sit
// in a hashtable passed with -InputObject: piping into ConvertTo-Json would
// unroll a one-element list into a bare object.
const windowsPortsScript = `$tcp = @(Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, @{Name='State';Expression={[int]$_.State}}, OwningProcess)
$udp = @(Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess)
ConvertTo-Json -Depth 3 -InputObject @{ tcp = $tcp; udp = $udp }`

func (p *mqlPorts) parseWindowsPorts(r io.Reader, processes map[int64]*mqlProcess) ([]any, error) {
	conns, err := ports.ParseWindowsNetConnections(r)
	if err != nil {
		return nil, err
	}
	return p.windowsPorts(conns, processes)
}

func (p *mqlPorts) windowsPorts(conns *ports.WinConnections, processes map[int64]*mqlProcess) ([]any, error) {
	portList := conns.TCP

	var res []any
	for i := range portList {
		port := portList[i]

		var state string
		switch port.State {
		case ports.Listen:
			state = TCP_STATES[10]
		case ports.Closed:
			state = TCP_STATES[7]
		case ports.SynSent:
			state = TCP_STATES[2]
		case ports.SynReceived:
			state = TCP_STATES[3]
		case ports.Established:
			state = TCP_STATES[1]
		case ports.FinWait1:
			state = TCP_STATES[4]
		case ports.FinWait2:
			state = TCP_STATES[5]
		case ports.CloseWait:
			state = TCP_STATES[8]
		case ports.Closing:
			state = TCP_STATES[11]
		case ports.LastAck:
			state = TCP_STATES[9]
		case ports.TimeWait:
			state = TCP_STATES[6]
		case ports.DeleteTCB:
			state = "deletetcb"
		case ports.Bound:
			state = "bound"
		}

		process := processes[port.OwningProcess]

		protocol := "tcp4"
		if strings.Contains(port.LocalAddress, ":") {
			protocol = "tcp6"
		}

		obj, err := CreateResource(p.MqlRuntime, "port", map[string]*llx.RawData{
			"protocol":      llx.StringData(protocol),
			"port":          llx.IntData(port.LocalPort),
			"address":       llx.StringData(port.LocalAddress),
			"user":          llx.ResourceData(nil, "user"),
			"process":       llx.ResourceData(process, "process"),
			"state":         llx.StringData(state),
			"remoteAddress": llx.StringData(port.RemoteAddress),
			"remotePort":    llx.IntData(port.RemotePort),
		})
		if err != nil {
			log.Error().Err(err).Send()
			return nil, err
		}

		portObj := obj.(*mqlPort)
		if process == nil {
			portObj.Process.State = plugin.StateIsSet | plugin.StateIsNull
		}

		res = append(res, obj)
	}

	// UDP endpoints have no state or peer. They read the way Linux reports an
	// unconnected socket in /proc/net/udp, as the FreeBSD ports do: "close",
	// with no remote address.
	for _, ep := range conns.UDP {
		protocol := "udp4"
		if strings.Contains(ep.LocalAddress, ":") {
			protocol = "udp6"
		}
		process := processes[ep.OwningProcess]
		obj, err := CreateResource(p.MqlRuntime, "port", map[string]*llx.RawData{
			"protocol":      llx.StringData(protocol),
			"port":          llx.IntData(ep.LocalPort),
			"address":       llx.StringData(ep.LocalAddress),
			"user":          llx.ResourceData(nil, "user"),
			"process":       llx.ResourceData(process, "process"),
			"state":         llx.StringData(TCP_STATES[7]),
			"remoteAddress": llx.StringData(""),
			"remotePort":    llx.IntData(0),
		})
		if err != nil {
			return nil, err
		}
		portObj := obj.(*mqlPort)
		if process == nil {
			portObj.Process.State = plugin.StateIsSet | plugin.StateIsNull
		}
		res = append(res, obj)
	}
	return res, nil
}

// macOS Implementation

// expandWildcardAddress spells out the wildcard bind lsof and sockstat write
// as "*".
// A socket bound there listens on every address on every interface, so it maps
// to the unspecified address -- 0.0.0.0 for IPv4, :: for IPv6 -- which is how
// the same bind reads on Linux. It is emphatically not loopback: mapping it to
// 127.0.0.1 reports a listener reachable from the network as a local-only one,
// and silently passes any check looking for exposed ports.
func expandWildcardAddress(address string, protocol string) string {
	if !strings.HasPrefix(address, "*") {
		return address
	}
	if strings.HasSuffix(protocol, "6") {
		return strings.Replace(address, "*", "::", 1)
	}
	return strings.Replace(address, "*", "0.0.0.0", 1)
}

// listMacos reads the internet sockets from lsof, or from netstat when the
// scan does not run as root.
func (p *mqlPorts) listMacos() ([]any, error) {
	conn := p.MqlRuntime.Connection.(shared.Connection)

	users, err := p.users()
	if err != nil {
		return nil, err
	}

	processes, err := p.processesByPid()
	if err != nil {
		return nil, err
	}

	sockets, err := macosSocketsFor(conn)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(sockets))
	for _, s := range sockets {
		mqlProcess := processes[s.pid]
		obj, err := CreateResource(p.MqlRuntime, "port", map[string]*llx.RawData{
			"protocol":      llx.StringData(s.protocol),
			"port":          llx.IntData(s.port),
			"address":       llx.StringData(s.address),
			"user":          portUser(users[s.uid]),
			"process":       llx.ResourceData(mqlProcess, "process"),
			"state":         llx.StringData(s.state),
			"remoteAddress": llx.StringData(s.remoteAddress),
			"remotePort":    llx.IntData(s.remotePort),
		})
		if err != nil {
			log.Error().Err(err).Send()
			return nil, err
		}
		portObj := obj.(*mqlPort)
		if mqlProcess == nil {
			portObj.Process.State = plugin.StateIsSet | plugin.StateIsNull
		}

		res = append(res, obj)
	}

	return res, nil
}

// errNetstatNoProcess says that netstat did not list the internet sockets
// with the process that holds each: an older netstat without the
// process:pid column, or one that printed no internet section at all (as
// non-root on a managed macOS 27.2.1 laptop, with exit code 0).
var errNetstatNoProcess = errors.New("netstat does not list the sockets with their processes")

// macosSocketsFor lists the internet sockets of a macOS host. lsof run by
// anyone but root lists only the sockets of the caller's own processes and
// says nothing about the rest: sshd's *:22, held by launchd as root, is
// missing. netstat -anv lists every socket with the pid that holds it to any
// user, so a scan that is not root reads that instead. When netstat cannot
// name the processes either, the partial lsof list is a refusal.
func macosSocketsFor(conn shared.Connection) ([]macosSocket, error) {
	if uid, ok := currentUID(conn); ok && uid != 0 {
		sockets, err := macosNetstatSockets(conn)
		if err == nil {
			return sockets, nil
		}
		if !errors.Is(err, errNetstatNoProcess) {
			return nil, err
		}
		if plugin.StructuredErrors() {
			return nil, llx.Forbidden(fmt.Errorf(
				"lsof run as uid %d lists only the sockets of that user's processes; scan as root to list every port", uid))
		}
		log.Warn().Int64("uid", uid).Msg("ports> lsof lists only the sockets of the scanning user's processes")
	}

	executedCmd, err := conn.RunCommand("lsof -nP -i -F")
	if err != nil {
		return nil, err
	}
	lsofProcesses, err := lsof.Parse(executedCmd.Stdout)
	if err != nil {
		return nil, err
	}
	return macosSockets(lsofProcesses)
}

// macosNetstatSockets reads every tcp and udp socket from netstat, and the
// owner of each from the uid of the process that holds it.
func macosNetstatSockets(conn shared.Connection) ([]macosSocket, error) {
	var sockets []macosSocket
	for _, proto := range []string{"tcp", "udp"} {
		cmd, err := conn.RunCommand("netstat -anv -p " + proto)
		if err != nil {
			return nil, err
		}
		if cmd.ExitStatus != 0 {
			stderr, _ := io.ReadAll(cmd.Stderr)
			return nil, fmt.Errorf("netstat -anv -p %s failed with exit code %d: %s", proto, cmd.ExitStatus, strings.TrimSpace(string(stderr)))
		}
		res, err := parseMacosNetstat(cmd.Stdout)
		if err != nil {
			return nil, err
		}
		sockets = append(sockets, res...)
	}

	cmd, err := conn.RunCommand("ps -axo pid=,uid=")
	if err != nil {
		return nil, err
	}
	if cmd.ExitStatus != 0 {
		return nil, fmt.Errorf("ps -axo pid=,uid= failed with exit code %d", cmd.ExitStatus)
	}
	uids := map[int64]int64{}
	for pid, v := range processmgr.ParsePsComms(cmd.Stdout) {
		if uid, err := strconv.ParseInt(v, 10, 64); err == nil {
			uids[pid] = uid
		}
	}
	for i := range sockets {
		if uid, ok := uids[sockets[i].pid]; ok {
			sockets[i].uid = uid
		} else {
			// the process exited (a socket in TIME_WAIT outlives it)
			sockets[i].uid = -1
		}
	}
	return sockets, nil
}

// macosNetstatStates maps the BSD netstat (state) column onto TCP_STATES.
var macosNetstatStates = map[string]string{
	"CLOSED":      TCP_STATES[7],
	"LISTEN":      TCP_STATES[10],
	"SYN_SENT":    TCP_STATES[2],
	"SYN_RCVD":    TCP_STATES[3],
	"ESTABLISHED": TCP_STATES[1],
	"CLOSE_WAIT":  TCP_STATES[8],
	"FIN_WAIT_1":  TCP_STATES[4],
	"CLOSING":     TCP_STATES[11],
	"LAST_ACK":    TCP_STATES[9],
	"FIN_WAIT_2":  TCP_STATES[5],
	"TIME_WAIT":   TCP_STATES[6],
}

// parseMacosNetstat parses the internet sockets of macOS `netstat -anv`:
//
//	Proto Recv-Q Send-Q  Local Address  Foreign Address  (state)  rxbytes txbytes rhiwat shiwat  process:pid  state options ...
//	tcp4       0      0  *.22           *.*              LISTEN         0       0 131072 131072    launchd:1  00180 00000006 ...
//	udp4       0      0  *.88           *.*                             0       0 786896   9216      kdc:144  00180 00000004 ...
//
// udp rows leave (state) empty. The process name may hold spaces and is
// empty for a socket whose process exited, so the pid is read after the last
// colon of the columns between shiwat and the columns the header lists after
// process:pid. Output without that header is errNetstatNoProcess, never an
// empty list. A tcp46 or udp46 socket accepts IPv4 and IPv6 and reads as
// tcp6 or udp6, as lsof reports it.
func parseMacosNetstat(r io.Reader) ([]macosSocket, error) {
	trailing := -1
	var res []macosSocket
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "Proto" {
			if strings.Contains(line, "Local Address") {
				if i := slices.Index(fields, "process:pid"); i >= 0 {
					trailing = len(fields) - i - 1
				}
			}
			continue
		}

		var protocol string
		switch fields[0] {
		case "tcp4", "tcp6", "udp4", "udp6":
			protocol = fields[0]
		case "tcp46", "udp46":
			protocol = fields[0][:3] + "6"
		default:
			continue
		}
		if trailing < 0 {
			return nil, errNetstatNoProcess
		}

		head := 9 // proto, recv-q, send-q, local, foreign, rxbytes, txbytes, rhiwat, shiwat
		isTCP := strings.HasPrefix(protocol, "tcp")
		if isTCP {
			head++ // (state)
		}
		if len(fields) < head+1+trailing {
			return nil, errors.New("netstat line not supported: " + line)
		}
		owner := strings.Join(fields[head:len(fields)-trailing], " ")
		_, pidStr, ok := strings.CutLast(owner, ":")
		if !ok {
			return nil, errors.New("netstat line not supported: " + line)
		}
		pid, err := strconv.ParseInt(pidStr, 10, 64)
		if err != nil {
			return nil, errors.New("netstat line not supported: " + line)
		}

		localAddress, localPort, err := splitNetstatAddress(fields[3])
		if err != nil {
			return nil, errors.New("netstat line not supported: " + line)
		}
		remoteAddress, remotePort, err := splitNetstatAddress(fields[4])
		if err != nil {
			return nil, errors.New("netstat line not supported: " + line)
		}
		if remoteAddress == "*" {
			// no peer, as lsof prints a socket without "->"
			remoteAddress = ""
		}

		var state string
		if isTCP {
			var ok bool
			if state, ok = macosNetstatStates[fields[5]]; !ok {
				state = fields[5]
			}
		} else if remotePort == 0 && isUnspecifiedAddress(remoteAddress) {
			state = TCP_STATES[7]
		} else {
			state = TCP_STATES[1]
		}

		res = append(res, macosSocket{
			pid:           pid,
			protocol:      protocol,
			address:       expandWildcardAddress(localAddress, protocol),
			port:          localPort,
			remoteAddress: remoteAddress,
			remotePort:    remotePort,
			state:         state,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if trailing < 0 {
		return nil, errNetstatNoProcess
	}
	return res, nil
}

// splitNetstatAddress splits a BSD netstat address, "<host>.<port>", at its
// last dot: "*.22", "127.0.0.1.5432", "::1.5432", "fe80::1%lo0.123". A "*"
// port is 0.
func splitNetstatAddress(s string) (string, int64, error) {
	host, port, ok := strings.CutLast(s, ".")
	if !ok || host == "" {
		return "", 0, errors.New("address not supported: " + s)
	}
	if port == "*" {
		return host, 0, nil
	}
	p, err := strconv.ParseInt(port, 10, 64)
	if err != nil {
		return "", 0, err
	}
	return host, p, nil
}

// currentUID returns the uid commands run as on the connection. ok is false
// when it cannot be read.
func currentUID(conn shared.Connection) (int64, bool) {
	cmd, err := conn.RunCommand("id -u")
	if err != nil || cmd.ExitStatus != 0 {
		return 0, false
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return 0, false
	}
	uid, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0, false
	}
	return uid, true
}

// macosSocket is one internet socket from lsof, ready to become a port.
type macosSocket struct {
	pid           int64
	uid           int64
	protocol      string
	address       string
	port          int64
	remoteAddress string
	remotePort    int64
	state         string
}

// macosSockets turns lsof's internet files into sockets, one per socket.
// lsof prints a file per descriptor: launchd holds each socket it listens on
// for a job in two descriptors, and the processes of a forking server
// (nginx, httpd) all hold the listener they inherited. Its DEVICE field is
// the kernel address of the socket, so a repeated address is the same socket
// and is listed once, under the first process that holds it.
func macosSockets(procs []lsof.Process) ([]macosSocket, error) {
	var res []macosSocket
	seen := map[string]struct{}{}
	for i := range procs {
		process := procs[i]
		for j := range process.FileDescriptors {
			fd := process.FileDescriptors[j]
			if fd.Type != lsof.FileTypeIPv4 && fd.Type != lsof.FileTypeIPv6 {
				continue
			}
			if fd.DeviceCharacterCode != "" {
				if _, ok := seen[fd.DeviceCharacterCode]; ok {
					continue
				}
				seen[fd.DeviceCharacterCode] = struct{}{}
			}

			uid, err := strconv.ParseInt(process.UID, 10, 64)
			if err != nil {
				return nil, err
			}
			pid, err := strconv.ParseInt(process.PID, 10, 64)
			if err != nil {
				return nil, err
			}

			protocol := strings.ToLower(fd.Protocol)
			if fd.Type == lsof.FileTypeIPv6 {
				protocol = protocol + "6"
			} else {
				protocol = protocol + "4"
			}

			localAddress, localPort, remoteAddress, remotePort, err := fd.NetworkFile()
			if err != nil {
				return nil, err
			}

			res = append(res, macosSocket{
				pid:           pid,
				uid:           uid,
				protocol:      protocol,
				address:       expandWildcardAddress(localAddress, protocol),
				port:          localPort,
				remoteAddress: remoteAddress,
				remotePort:    remotePort,
				state:         macosPortState(fd, protocol, remoteAddress, remotePort),
			})
		}
	}
	return res, nil
}

// macosPortState returns the state of an lsof socket in the TCP_STATES
// vocabulary. lsof gives udp sockets no state. They read the way Linux
// reports the same socket in /proc/net/udp: "close" while unconnected and
// "established" once connect() has fixed a peer.
func macosPortState(fd lsof.FileDescriptor, protocol string, remoteAddress string, remotePort int64) string {
	if strings.HasPrefix(protocol, "udp") {
		if remotePort == 0 && isUnspecifiedAddress(remoteAddress) {
			return TCP_STATES[7]
		}
		return TCP_STATES[1]
	}
	if state, ok := TCP_STATES[fd.TcpState()]; ok {
		return state
	}
	return "unknown"
}

// freebsdPortStates maps sockstat's CONN STATE column onto the canonical
// TCP_STATES vocabulary, so `state == "listen"` behaves the same on FreeBSD as
// everywhere else.
var freebsdPortStates = map[string]string{
	"LISTEN":      TCP_STATES[10],
	"ESTABLISHED": TCP_STATES[1],
	"SYN_SENT":    TCP_STATES[2],
	"SYN_RCVD":    TCP_STATES[3],
	"FIN_WAIT_1":  TCP_STATES[4],
	"FIN_WAIT_2":  TCP_STATES[5],
	"TIME_WAIT":   TCP_STATES[6],
	"CLOSED":      TCP_STATES[7],
	"CLOSE_WAIT":  TCP_STATES[8],
	"LAST_ACK":    TCP_STATES[9],
	"CLOSING":     TCP_STATES[11],
}

// freebsdPortState translates one sockstat CONN STATE token onto the canonical
// TCP_STATES vocabulary. An unrecognised token passes through unchanged rather
// than becoming "", so a state FreeBSD adds later is still visible instead of
// silently reading as no state at all.
//
// sockstat gives udp sockets no state. They read the way Linux reports the same
// socket in /proc/net/udp: "close" while unconnected (bound, waiting for
// datagrams from anyone) and "established" once connect() has fixed a peer.
func freebsdPortState(raw string, protocol string, remoteAddress string) string {
	if raw == "" {
		if strings.HasPrefix(protocol, "udp") {
			if remoteAddress == "" {
				return TCP_STATES[7]
			}
			return TCP_STATES[1]
		}
		return ""
	}
	if state, ok := freebsdPortStates[raw]; ok {
		return state
	}
	return raw
}

// listFreebsd reads sockets from sockstat, which is part of the base system.
func (p *mqlPorts) listFreebsd() ([]any, error) {
	// sockstat names the owning user, so look users up by name. The uid-keyed
	// map cannot stand in: FreeBSD ships root and toor both with uid 0, and
	// whichever came last in passwd took the slot, so every root-owned socket
	// found no user named root.
	usersObj, err := CreateResource(p.MqlRuntime, "users", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	allUsers := usersObj.(*mqlUsers)
	if err := allUsers.refreshCache(nil); err != nil {
		return nil, err
	}
	usersByName := allUsers.usersByName

	processes, err := p.processesByPid()
	if err != nil {
		return nil, err
	}

	conn := p.MqlRuntime.Connection.(shared.Connection)
	// -w keeps sockstat from cutting addresses to the column width, which
	// otherwise truncates a scoped IPv6 address and loses its port. -s is not
	// available on every release; the listing without it still carries every
	// socket, only without the state column.
	var executedCmd *shared.Command
	for _, cmd := range []string{"sockstat -46 -s -w", "sockstat -46 -w", "sockstat -46"} {
		executedCmd, err = conn.RunCommand(cmd)
		if err != nil {
			return nil, err
		}
		if executedCmd.ExitStatus == 0 {
			break
		}
	}
	if executedCmd.ExitStatus != 0 {
		return nil, errors.New("could not list ports: sockstat failed")
	}

	entries, err := ports.ParseSockstat(executedCmd.Stdout)
	if err != nil {
		return nil, err
	}
	// Without the merge, the second row of a shared socket resolved to the
	// cached resource of the first, listing one port twice under one process.
	entries = ports.MergeSharedSockets(entries)

	res := []any{}
	for i := range entries {
		entry := entries[i]

		state := freebsdPortState(entry.State, entry.Protocol, entry.RemoteAddress)

		args := map[string]*llx.RawData{
			"protocol":      llx.StringData(entry.Protocol),
			"port":          llx.IntData(entry.LocalPort),
			"address":       llx.StringData(expandWildcardAddress(entry.LocalAddress, entry.Protocol)),
			"state":         llx.StringData(state),
			"remoteAddress": llx.StringData(entry.RemoteAddress),
			"remotePort":    llx.IntData(entry.RemotePort),
		}

		mqlUser := usersByName[entry.User]
		if mqlUser != nil {
			args["user"] = llx.ResourceData(mqlUser, "user")
		}

		// A socket no process holds (TIME_WAIT) has no pid, which parses as 0,
		// and FreeBSD's pid 0 is the kernel itself.
		var mqlProcess *mqlProcess
		if entry.Pid > 0 {
			mqlProcess = processes[entry.Pid]
		}
		if mqlProcess != nil {
			args["process"] = llx.ResourceData(mqlProcess, "process")
		}

		obj, err := CreateResource(p.MqlRuntime, "port", args)
		if err != nil {
			return nil, err
		}

		portObj := obj.(*mqlPort)
		if mqlProcess == nil {
			portObj.Process.State = plugin.StateIsSet | plugin.StateIsNull
		}
		if mqlUser == nil {
			portObj.User.State = plugin.StateIsSet | plugin.StateIsNull
		}

		res = append(res, obj)
	}

	return res, nil
}

// AIX Implementation

// AIX state tokens mapped onto the canonical TCP_STATES vocabulary, so a query
// filtering on `state == "listen"` behaves the same on AIX as anywhere else.
// AIX reports no state for UDP (it is stateless) and that empty value is kept
// as-is rather than invented into a state.
var aixTcpStates = map[string]string{
	"LISTEN":       TCP_STATES[10],
	"ESTABLISHED":  TCP_STATES[1],
	"SYN_SENT":     TCP_STATES[2],
	"SYN_RCVD":     TCP_STATES[3],
	"SYN_RECEIVED": TCP_STATES[3],
	"FIN_WAIT_1":   TCP_STATES[4],
	"FIN_WAIT_2":   TCP_STATES[5],
	"TIME_WAIT":    TCP_STATES[6],
	"CLOSED":       TCP_STATES[7],
	"CLOSE":        TCP_STATES[7],
	"CLOSE_WAIT":   TCP_STATES[8],
	"LAST_ACK":     TCP_STATES[9],
	"CLOSING":      TCP_STATES[11],
}

// aixPortState translates one AIX netstat state token. An empty token stays
// empty (UDP rows, which carry no state), and anything unrecognised becomes
// "unknown" rather than a state string invented outside TCP_STATES.
func aixPortState(raw string) string {
	if raw == "" {
		return ""
	}
	if state, ok := aixTcpStates[raw]; ok {
		return state
	}
	return "unknown"
}

// listAix reads AIX sockets from netstat.
//
// Unlike the other platforms this yields no owning process: netstat reports a
// PCB address rather than a PID, and resolving one to a process needs `rmsock`,
// which is root-only and costs an exec per socket. `process` and `user` are
// therefore null on AIX, and `address`, `port`, `state` and the remote endpoint
// carry the signal.
func (p *mqlPorts) listAix() ([]any, error) {
	conn := p.MqlRuntime.Connection.(shared.Connection)

	// -a includes listening sockets (servers), -n keeps addresses numeric so no
	// name resolution is attempted per row.
	executedCmd, err := conn.RunCommand("netstat -an")
	if err != nil {
		return nil, err
	}

	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to retrieve network connections: " + string(stderr))
	}

	return p.parseAixPorts(executedCmd.Stdout)
}

func (p *mqlPorts) parseAixPorts(r io.Reader) ([]any, error) {
	portList, err := ports.ParseAixNetstat(r)
	if err != nil {
		return nil, err
	}

	res := []any{}
	for i := range portList {
		port := portList[i]

		obj, err := CreateResource(p.MqlRuntime, "port", map[string]*llx.RawData{
			"protocol":      llx.StringData(port.Protocol),
			"port":          llx.IntData(port.LocalPort),
			"address":       llx.StringData(port.LocalAddress),
			"user":          llx.ResourceData(nil, "user"),
			"process":       llx.ResourceData(nil, "process"),
			"state":         llx.StringData(aixPortState(port.State)),
			"remoteAddress": llx.StringData(port.RemoteAddress),
			"remotePort":    llx.IntData(port.RemotePort),
		})
		if err != nil {
			log.Error().Err(err).Send()
			return nil, err
		}

		// netstat cannot name the owner, so mark it resolved-and-null instead of
		// leaving the lazy process() accessor to be called per row.
		portObj := obj.(*mqlPort)
		portObj.Process.State = plugin.StateIsSet | plugin.StateIsNull

		res = append(res, obj)
	}

	return res, nil
}

// Solaris Implementation

// Solaris netstat state tokens mapped onto the canonical TCP_STATES vocabulary.
// A socket bound to a port but neither listening nor connected reads "close",
// which is how Linux reports the same socket. UDP follows the FreeBSD mapping:
// an unconnected socket is "close", a connected one "established".
var solarisPortStates = map[string]string{
	"LISTEN":       TCP_STATES[10],
	"ESTABLISHED":  TCP_STATES[1],
	"SYN_SENT":     TCP_STATES[2],
	"SYN_RECEIVED": TCP_STATES[3],
	"FIN_WAIT_1":   TCP_STATES[4],
	"FIN_WAIT_2":   TCP_STATES[5],
	"TIME_WAIT":    TCP_STATES[6],
	"CLOSED":       TCP_STATES[7],
	"BOUND":        TCP_STATES[7],
	"CLOSE_WAIT":   TCP_STATES[8],
	"LAST_ACK":     TCP_STATES[9],
	"CLOSING":      TCP_STATES[11],
	"Unbound":      TCP_STATES[7],
	"Idle":         TCP_STATES[7],
	"Connected":    TCP_STATES[1],
}

// solarisPortState translates one Solaris netstat state token. Anything
// unrecognised passes through unchanged rather than reading as no state.
func solarisPortState(raw string) string {
	if state, ok := solarisPortStates[raw]; ok {
		return state
	}
	return raw
}

// listSolaris reads sockets from netstat. Solaris 11.2 and later accept -u,
// which adds the owning user and pid to every row; older releases reject it
// and the plain listing still carries every socket, only without an owner.
func (p *mqlPorts) listSolaris() ([]any, error) {
	conn := p.MqlRuntime.Connection.(shared.Connection)

	var executedCmd *shared.Command
	var err error
	for _, cmd := range []string{"netstat -anu", "netstat -an"} {
		executedCmd, err = conn.RunCommand(cmd)
		if err != nil {
			return nil, err
		}
		if executedCmd.ExitStatus == 0 {
			break
		}
	}
	if executedCmd.ExitStatus != 0 {
		stderr, _ := io.ReadAll(executedCmd.Stderr)
		return nil, errors.New("failed to retrieve network connections: " + string(stderr))
	}

	entries, err := ports.ParseSolarisNetstat(executedCmd.Stdout)
	if err != nil {
		return nil, err
	}

	// Only the -u listing names owners; without it there is nothing to join
	// against, so users and processes are not loaded.
	var usersByName map[string]*mqlUser
	var processes map[int64]*mqlProcess
	if slices.ContainsFunc(entries, func(e ports.SolarisPort) bool { return e.Pid > 0 }) {
		usersObj, err := CreateResource(p.MqlRuntime, "users", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		allUsers := usersObj.(*mqlUsers)
		if err := allUsers.refreshCache(nil); err != nil {
			return nil, err
		}
		usersByName = allUsers.usersByName

		processes, err = p.processesByPid()
		if err != nil {
			return nil, err
		}
	}

	res := []any{}
	for i := range entries {
		entry := entries[i]

		args := map[string]*llx.RawData{
			"protocol":      llx.StringData(entry.Protocol),
			"port":          llx.IntData(entry.LocalPort),
			"address":       llx.StringData(entry.LocalAddress),
			"state":         llx.StringData(solarisPortState(entry.State)),
			"remoteAddress": llx.StringData(entry.RemoteAddress),
			"remotePort":    llx.IntData(entry.RemotePort),
		}

		mqlUser := usersByName[entry.User]
		if mqlUser != nil {
			args["user"] = llx.ResourceData(mqlUser, "user")
		}
		var mqlProcess *mqlProcess
		if entry.Pid > 0 {
			mqlProcess = processes[entry.Pid]
		}
		if mqlProcess != nil {
			args["process"] = llx.ResourceData(mqlProcess, "process")
		}

		obj, err := CreateResource(p.MqlRuntime, "port", args)
		if err != nil {
			return nil, err
		}

		portObj := obj.(*mqlPort)
		if mqlProcess == nil {
			portObj.Process.State = plugin.StateIsSet | plugin.StateIsNull
		}
		if mqlUser == nil {
			portObj.User.State = plugin.StateIsSet | plugin.StateIsNull
		}

		res = append(res, obj)
	}

	return res, nil
}

type mqlPortInternal struct {
	inode int64
}

func (s *mqlPort) id() (string, error) {
	return fmt.Sprintf("port: %s/%s:%d/%s:%d/%s",
		s.Protocol.Data, s.Address.Data, s.Port.Data,
		s.RemoteAddress.Data, s.RemotePort.Data, s.State.Data), nil
}

// tlsDialTarget turns a port's address and protocol into the host and protocol
// a TLS connection to that port dials.
//
// The port parsers write an IPv6 address bracketed ("[::1]" from /proc/net,
// Windows, AIX and Solaris) or bare ("::1" from lsof and sockstat). The socket
// takes a bare host, since the dial adds the brackets itself. A listener on the
// unspecified address, or with no address, is reached over loopback. An
// IPv4-mapped address ("::ffff:127.0.0.1") is an IPv4 peer, which a tcp6 dial
// refuses, so it is dialed as IPv4. A zone ("fe80::1%eth0") is kept, as a
// link-local address cannot be dialed without it.
func tlsDialTarget(address string, proto string) (string, string) {
	host := address
	if len(host) > 1 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}

	addr, err := netip.ParseAddr(host)
	if host != "" && err != nil {
		return host, proto
	}

	if addr.Is4In6() {
		addr = addr.Unmap()
		if v4, ok := strings.CutSuffix(proto, "6"); ok {
			proto = v4 + "4"
		}
	}

	if host == "" || addr.IsUnspecified() {
		if addr.Is6() || strings.HasSuffix(proto, "6") {
			return "::1", proto
		}
		return "127.0.0.1", proto
	}

	return addr.String(), proto
}

// networkHoster is a connection to a target the scanner reaches over the
// network (SSH, WinRM), where NetworkHost is the address it reached it at.
type networkHoster interface {
	NetworkHost() (string, bool)
}

// remoteTLSDialTarget turns a port's address and protocol into what a TLS
// connection from the scanner dials when the port belongs to a target the
// scanner reached at host. The scanner's own loopback is a different machine,
// so a listener on the unspecified address, or on a specific address of the
// target, is dialed at host. A listener on the target's loopback accepts no
// connection from the scanner and is an error. When host itself is a
// loopback address (a scan of the scanning machine over SSH), the port is
// dialed as on a local connection.
func remoteTLSDialTarget(address string, proto string, host string) (string, string, error) {
	hostAddr, hostErr := netip.ParseAddr(host)
	if host == "localhost" || (hostErr == nil && hostAddr.Unmap().IsLoopback()) {
		address, proto = tlsDialTarget(address, proto)
		return address, proto, nil
	}

	bind := strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	if addr, err := netip.ParseAddr(bind); (err == nil && addr.Unmap().IsLoopback()) || bind == "localhost" {
		return "", "", fmt.Errorf("cannot test TLS from the scanner: the listener on %s accepts only connections from the target itself", bind)
	}

	// dial host in its own address family; a hostname may resolve to either
	base := strings.TrimRight(proto, "46")
	switch {
	case hostErr != nil:
		proto = base
	case hostAddr.Unmap().Is4():
		hostAddr = hostAddr.Unmap()
		proto = base + "4"
	default:
		proto = base + "6"
	}
	if hostErr == nil {
		host = hostAddr.String()
	}
	return host, proto, nil
}

// answersTLS reports whether a socket can answer a TLS handshake: a TCP
// socket in the listen state, bound to a port. A UDP socket receives no TLS
// records (DTLS frames them differently), an established or closing TCP
// socket accepts no new connection, and a socket on port 0 is bound to no
// port. Dialing any of them from the scanner waits out a connect or
// handshake deadline, which a host with many such sockets paid once for
// each of them.
func answersTLS(protocol string, state string, port int64) bool {
	return strings.HasPrefix(protocol, "tcp") && state == TCP_STATES[10] && port != 0
}

func (s *mqlPort) tls(address string, port int64, proto string) (plugin.Resource, error) {
	if !answersTLS(proto, s.State.Data, port) {
		s.Tls.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	// The prefetch starts only after this port's tls exists. Creating it starts
	// and connects the network provider, and the runtime makes a provider
	// visible before its connection is up: probes racing the first start
	// failed with "no connection to provider", this port's included.
	res, err := s.tlsResource(address, port, proto)
	if err != nil {
		return nil, err
	}
	s.prefetchListeningTLS()
	return res, nil
}

// The prefetch bounds the TLS probes it runs at once. Each probe opens up to
// nine connections, one per protocol version and per key exchange group
// probe. On a local scan they stay on the loopback, and a host with 200
// listening sockets finished its probes in a third of the time with 64
// workers than with 16. Over SSH or WinRM the scanner probes the target
// across the network, where hundreds of connections at once look like a port
// scan to rate limiters and intrusion detection.
const (
	tlsPrefetchWorkersLocal  = 64
	tlsPrefetchWorkersRemote = 16
)

// tlsPrefetchWorkers returns how many TLS probes run at once for a
// connection of type t.
func tlsPrefetchWorkers(t shared.ConnectionType) int {
	if t == shared.Type_Local {
		return tlsPrefetchWorkersLocal
	}
	return tlsPrefetchWorkersRemote
}

// prefetchListeningTLS starts the TLS probes of every listening port the
// first time tls is read on one of them. A query reads tls one port after
// another, and every port that does not answer a ClientHello costs a full
// probe deadline, so a host with many such sockets spent minutes waiting.
// The probes run in the background through the network provider, which
// caches each port's result and makes a later read of the same port wait for
// the probe in flight instead of starting another.
func (s *mqlPort) prefetchListeningTLS() {
	obj, err := CreateResource(s.MqlRuntime, "ports", map[string]*llx.RawData{})
	if err != nil {
		return
	}
	ports := obj.(*mqlPorts)
	targets := tlsPrefetchTargets(ports, s)
	if targets == nil {
		return
	}
	workers := tlsPrefetchWorkers(s.MqlRuntime.Connection.(shared.Connection).Type())
	ports.tlsPrefetch.Do(func() {
		go prefetchTLS(targets, workers, (*mqlPort).probeTLS)
	})
}

// tlsPrefetchTargets returns the listening ports to probe when tls is read on
// port, or nil when port is not one of them: a port from ports.list or a
// query that never listed the listening ports starts no probes.
func tlsPrefetchTargets(ports *mqlPorts, port *mqlPort) []*mqlPort {
	if !ports.Listening.IsSet() || ports.Listening.Error != nil {
		return nil
	}
	res := make([]*mqlPort, 0, len(ports.Listening.Data))
	found := false
	for _, x := range ports.Listening.Data {
		p, ok := x.(*mqlPort)
		if !ok {
			continue
		}
		if p == port {
			found = true
		}
		if !answersTLS(p.Protocol.Data, p.State.Data, p.Port.Data) {
			continue
		}
		res = append(res, p)
	}
	if !found {
		return nil
	}
	return res
}

// prefetchTLS runs probe on every port, at most workers at a time, and
// returns when all are done.
func prefetchTLS(ports []*mqlPort, workers int, probe func(*mqlPort)) {
	queue := make(chan *mqlPort)
	var wg sync.WaitGroup
	for range min(workers, len(ports)) {
		wg.Go(func() {
			for p := range queue {
				probe(p)
			}
		})
	}
	for _, p := range ports {
		queue <- p
	}
	close(queue)
	wg.Wait()
}

// probeTLS reads the port's TLS params, which runs the handshake probes in
// the network provider. Errors are left to the read that asks for them.
func (s *mqlPort) probeTLS() {
	res, err := s.tlsResource(s.Address.Data, s.Port.Data, s.Protocol.Data)
	if err != nil {
		return
	}
	_, _ = s.MqlRuntime.GetSharedData("tls", res.MqlID(), "params")
}

func (s *mqlPort) tlsResource(address string, port int64, proto string) (plugin.Resource, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)
	if conn.Type() == shared.Type_Local {
		address, proto = tlsDialTarget(address, proto)
	} else {
		// The TLS connection is made from the scanner, not through the
		// connection, so it has to dial the target's network address.
		nh, ok := conn.(networkHoster)
		if !ok {
			return nil, fmt.Errorf("cannot test TLS on a port over a %s connection: the scanner has no network path to the target", conn.Type())
		}
		host, ok := nh.NetworkHost()
		if !ok {
			return nil, errors.New("cannot test TLS on a port: the scanner does not reach the target over the network")
		}
		var err error
		if address, proto, err = remoteTLSDialTarget(address, proto, host); err != nil {
			return nil, err
		}
	}

	socket, err := s.MqlRuntime.CreateSharedResource("socket", map[string]*llx.RawData{
		"protocol": llx.StringData(proto),
		"port":     llx.IntData(port),
		"address":  llx.StringData(address),
	})
	if err != nil {
		return nil, err
	}

	return s.MqlRuntime.CreateSharedResource("tls", map[string]*llx.RawData{
		"socket":     llx.ResourceData(socket, "socket"),
		"domainName": llx.StringData(""),
	})
}

func (s *mqlPort) process() (*mqlProcess, error) {
	// At this point everything except for linux should have their port identified.
	// For linux we need to scour the /proc system, which takes a long time.
	// TODO: massively speed this up on linux with more approach.
	conn := s.MqlRuntime.Connection.(shared.Connection)
	pf := conn.Asset().Platform
	if !pf.IsFamily("linux") {
		return nil, errors.New("unable to detect process for this port")
	}

	obj, err := CreateResource(s.MqlRuntime, "ports", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	ports := obj.(*mqlPorts)

	// TODO: refresh on the fly, eg when loading this from a recording
	if s.inode == 0 {
		// Sockets without an owning process (TIME_WAIT, kernel-held sockets)
		// report inode 0 in /proc/net; that is a legitimate "no process",
		// not an error.
		s.Process.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	procs, err := ports.processesBySocket()
	if err != nil {
		// v13 resolved no process for a socket it could not see under
		// hidepid; keep that null until structured errors are the default.
		var hidden *processmgr.HiddenProcessesError
		if errors.As(err, &hidden) && !plugin.StructuredErrors() {
			s.Process = plugin.TValue[*mqlProcess]{State: plugin.StateIsSet | plugin.StateIsNull}
			return nil, nil
		}
		return nil, err
	}
	proc := procs[s.inode]
	if proc == nil {
		s.Process = plugin.TValue[*mqlProcess]{State: plugin.StateIsSet | plugin.StateIsNull}
	}
	return proc, nil
}
