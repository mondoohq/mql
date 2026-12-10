// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/connection"
)

// sshClientIdent is the identification string the probe sends (RFC 4253 4.2).
const sshClientIdent = "SSH-2.0-mql\r\n"

// sshProbeTimeout bounds the whole SSH probe: connect, banner and KEXINIT.
var sshProbeTimeout = 5 * time.Second

const (
	// a server may send other lines before its identification (RFC 4253
	// 4.2); the probe reads at most this many
	sshMaxPreBannerLines = 32
	// RFC 4253 6.1: implementations must handle packets of 35000 bytes
	sshMaxPacketLen = 35000
	sshMsgKexinit   = 20
)

// sshKexinit holds the server's identification and its SSH_MSG_KEXINIT
// algorithm lists (RFC 4253 7.1).
type sshKexinit struct {
	banner                string
	kexAlgorithms         []string
	hostKeyAlgorithms     []string
	ciphersClientToServer []string
	ciphersServerToClient []string
	macsClientToServer    []string
	macsServerToClient    []string
}

func initSshServer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["socket"]; ok {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.HostConnection)
	address := conn.Conf.Host
	port := int64(22)

	if target, ok := args["target"]; ok {
		host, p, err := parseSshTarget(target.Value.(string))
		if err != nil {
			return nil, nil, err
		}
		address, port = host, p
		delete(args, "target")
	}

	socket, err := CreateResource(runtime, "socket", map[string]*llx.RawData{
		"protocol": llx.StringData("tcp"),
		"port":     llx.IntData(port),
		"address":  llx.StringData(address),
	})
	if err != nil {
		return nil, nil, err
	}
	args["socket"] = llx.ResourceData(socket, "socket")
	return args, nil, nil
}

// parseSshTarget splits "host", "host:port" or "[v6]:port" into host and
// port; the port defaults to 22.
func parseSshTarget(target string) (string, int64, error) {
	target = strings.TrimPrefix(target, "ssh://")
	if target == "" {
		return "", 0, errors.New("target must be provided in the form of host or host:port")
	}
	host, rawPort, err := net.SplitHostPort(target)
	if err != nil {
		// no port, or a bare IPv6 address
		return strings.Trim(target, "[]"), 22, nil
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return "", 0, errors.New("failed to parse port: " + rawPort)
	}
	return host, int64(port), nil
}

func (s *mqlSshServer) id() (string, error) {
	return "sshServer/" + s.Socket.Data.__id, nil
}

type mqlSshServerInternal struct {
	lock    sync.Mutex
	fetched bool
	kexinit *sshKexinit
	err     error
}

// fetch runs the probe once and caches its result.
func (s *mqlSshServer) fetch() (*sshKexinit, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.fetched {
		return s.kexinit, s.err
	}
	s.fetched = true

	socket := s.Socket.Data
	addr := net.JoinHostPort(socket.Address.Data, strconv.FormatInt(socket.Port.Data, 10))
	conn, err := net.DialTimeout("tcp", addr, sshProbeTimeout)
	if err != nil {
		s.err = err
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(sshProbeTimeout)); err != nil {
		s.err = err
		return nil, err
	}
	s.kexinit, s.err = readSshKexinit(conn)
	return s.kexinit, s.err
}

// readSshKexinit sends the client identification, then reads the server's
// identification line and its first binary packet, which RFC 4253 7.1
// requires to be the plaintext SSH_MSG_KEXINIT. The probe never sends its own
// KEXINIT, so no key exchange starts.
func readSshKexinit(conn io.ReadWriter) (*sshKexinit, error) {
	if _, err := io.WriteString(conn, sshClientIdent); err != nil {
		return nil, err
	}
	reader := bufio.NewReaderSize(conn, 4096)

	var banner string
	for i := 0; ; i++ {
		if i >= sshMaxPreBannerLines {
			return nil, errors.New("no SSH identification string from the server")
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) || len(line) > 255 {
				return nil, errors.New("no SSH identification string from the server")
			}
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			banner = line
			break
		}
	}
	if !strings.HasPrefix(banner, "SSH-2.0-") && !strings.HasPrefix(banner, "SSH-1.99-") {
		return nil, errors.New("the server does not speak SSH 2.0: " + banner)
	}

	header := make([]byte, 5)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	packetLen := binary.BigEndian.Uint32(header[0:4])
	padding := int(header[4])
	if packetLen < 2 || packetLen > sshMaxPacketLen || padding >= int(packetLen) {
		return nil, errors.New("malformed SSH packet length")
	}
	rest := make([]byte, packetLen-1)
	if _, err := io.ReadFull(reader, rest); err != nil {
		return nil, err
	}
	res, err := parseSshKexinit(rest[:len(rest)-padding])
	if err != nil {
		return nil, err
	}
	res.banner = banner
	return res, nil
}

// parseSshKexinit parses an SSH_MSG_KEXINIT payload (RFC 4253 7.1).
func parseSshKexinit(payload []byte) (*sshKexinit, error) {
	if len(payload) < 17 || payload[0] != sshMsgKexinit {
		return nil, errors.New("the server's first SSH packet is not a KEXINIT")
	}
	idx := 17 // message number and cookie
	// kex, host key, then cipher, MAC and compression for each direction;
	// the language lists that follow are not read
	lists := make([][]string, 8)
	for i := range lists {
		if idx+4 > len(payload) {
			return nil, errors.New("malformed SSH KEXINIT (truncated)")
		}
		l := int(binary.BigEndian.Uint32(payload[idx : idx+4]))
		idx += 4
		if l > len(payload)-idx {
			return nil, errors.New("malformed SSH KEXINIT (name-list runs past the packet)")
		}
		lists[i] = splitNameList(string(payload[idx : idx+l]))
		idx += l
	}
	return &sshKexinit{
		kexAlgorithms:         lists[0],
		hostKeyAlgorithms:     lists[1],
		ciphersClientToServer: lists[2],
		ciphersServerToClient: lists[3],
		macsClientToServer:    lists[4],
		macsServerToClient:    lists[5],
	}, nil
}

func splitNameList(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

// mergeNameLists returns the names of a, then those of b not in a.
func mergeNameLists(a, b []string) []any {
	res := make([]any, 0, len(a)+len(b))
	seen := make(map[string]struct{}, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, n := range list {
			if _, ok := seen[n]; ok {
				continue
			}
			seen[n] = struct{}{}
			res = append(res, n)
		}
	}
	return res
}

func toAnySlice(list []string) []any {
	res := make([]any, len(list))
	for i := range list {
		res[i] = list[i]
	}
	return res
}

func (s *mqlSshServer) banner() (string, error) {
	k, err := s.fetch()
	if err != nil {
		return "", err
	}
	return k.banner, nil
}

func (s *mqlSshServer) kexAlgorithms() ([]any, error) {
	k, err := s.fetch()
	if err != nil {
		return nil, err
	}
	return toAnySlice(k.kexAlgorithms), nil
}

func (s *mqlSshServer) hostKeyAlgorithms() ([]any, error) {
	k, err := s.fetch()
	if err != nil {
		return nil, err
	}
	return toAnySlice(k.hostKeyAlgorithms), nil
}

func (s *mqlSshServer) ciphers() ([]any, error) {
	k, err := s.fetch()
	if err != nil {
		return nil, err
	}
	return mergeNameLists(k.ciphersServerToClient, k.ciphersClientToServer), nil
}

func (s *mqlSshServer) macs() ([]any, error) {
	k, err := s.fetch()
	if err != nil {
		return nil, err
	}
	return mergeNameLists(k.macsServerToClient, k.macsClientToServer), nil
}
