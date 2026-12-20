// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"net/textproto"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/connection"
)

// defaultSmtpPort is where mail servers accept mail from other servers.
const defaultSmtpPort = 25

// smtpExchangeTimeout bounds the greeting and EHLO exchange once connected.
// Servers that delay their greeting to catch clients that talk first (greet
// pause) commonly wait 5 to 15 seconds. A var so tests can shorten it.
var smtpExchangeTimeout = 30 * time.Second

func initSmtp(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["socket"]; ok {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.HostConnection)
	address := conn.Conf.Host
	port := int64(defaultSmtpPort)
	// a connection given as smtp://host:port names the port to use; any other
	// connection port belongs to another protocol
	if conn.Conf.Runtime == "smtp" && conn.Conf.Port != 0 {
		port = int64(conn.Conf.Port)
	}

	if target, ok := args["target"]; ok {
		m := reTarget.FindStringSubmatch(target.Value.(string))
		if len(m) == 0 {
			return nil, nil, errors.New("target must be provided in the form of: target:port or target (port 25)")
		}
		if len(m[2]) != 0 {
			rawPort, err := strconv.ParseUint(m[2][1:], 10, 16)
			if err != nil {
				return nil, nil, errors.New("failed to parse port: " + m[2])
			}
			port = int64(rawPort)
		}
		address = m[1]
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

type mqlSmtpInternal struct {
	lock    sync.Mutex
	done    bool
	session *smtpSession
	err     error
}

func (s *mqlSmtp) id() (string, error) {
	return "smtp+" + s.Socket.Data.__id, nil
}

// smtpSession is what one connection to an SMTP server shows before TLS.
type smtpSession struct {
	banner string
	// ehloAccepted is false when the server rejected EHLO; extensions is then
	// empty.
	ehloAccepted bool
	extensions   map[string]string
}

func (s *mqlSmtp) probe() (*smtpSession, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.done {
		return s.session, s.err
	}
	socket := s.Socket.Data
	addr := net.JoinHostPort(socket.Address.Data, strconv.Itoa(int(socket.Port.Data)))
	s.session, s.err = readSmtpSession(socket.Protocol.Data, addr, DefaultDialerTimeout)
	s.done = true
	return s.session, s.err
}

// readSmtpSession connects to addr, reads the greeting, sends EHLO, and quits.
// It sends nothing else: no STARTTLS, no AUTH, no mail.
func readSmtpSession(proto, addr string, dialTimeout time.Duration) (*smtpSession, error) {
	conn, err := net.DialTimeout(proto, addr, dialTimeout)
	if err != nil {
		return nil, llx.Unavailable(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(smtpExchangeTimeout)); err != nil {
		return nil, err
	}
	return smtpExchange(textproto.NewConn(conn), ehloName(conn.LocalAddr()))
}

func smtpExchange(tp *textproto.Conn, ehlo string) (*smtpSession, error) {
	_, banner, err := tp.ReadResponse(220)
	if err != nil {
		var protoErr textproto.ProtocolError
		if errors.As(err, &protoErr) {
			return nil, llx.MalformedData(errors.Wrap(err, "not an SMTP greeting"))
		}
		var replyErr *textproto.Error
		if errors.As(err, &replyErr) {
			// 554 on connect: the server refuses this client
			return nil, llx.Unavailable(errors.Wrap(err, "the SMTP server refused the connection"))
		}
		return nil, llx.Unavailable(errors.Wrap(err, "no SMTP greeting"))
	}

	res := &smtpSession{banner: banner, extensions: map[string]string{}}

	id, err := tp.Cmd("EHLO %s", ehlo)
	if err != nil {
		return nil, llx.Unavailable(err)
	}
	tp.StartResponse(id)
	_, reply, err := tp.ReadResponse(250)
	tp.EndResponse(id)
	if err == nil {
		res.ehloAccepted = true
		res.extensions = parseEhloExtensions(reply)
	} else {
		var replyErr *textproto.Error
		if !errors.As(err, &replyErr) {
			return nil, llx.Unavailable(err)
		}
		// a server that rejects EHLO advertises no extensions
	}

	// best effort: the session is read, a failed QUIT changes nothing
	if id, err := tp.Cmd("QUIT"); err == nil {
		tp.StartResponse(id)
		_, _, _ = tp.ReadResponse(221)
		tp.EndResponse(id)
	}
	return res, nil
}

// errNoStartTLS is returned when a server's EHLO reply does not offer STARTTLS.
var errNoStartTLS = errors.New("the SMTP server does not offer STARTTLS")

// smtpStartTLS upgrades conn to TLS the way a mail client does: it reads the
// greeting, sends EHLO, and sends STARTTLS. On success the server waits for
// the ClientHello. The server sends nothing between its 220 reply to STARTTLS
// and the handshake, so no TLS byte is left in the reader this drops.
func smtpStartTLS(conn net.Conn) error {
	tp := textproto.NewConn(conn)
	if _, _, err := tp.ReadResponse(220); err != nil {
		return errors.Wrap(err, "no SMTP greeting")
	}
	id, err := tp.Cmd("EHLO %s", ehloName(conn.LocalAddr()))
	if err != nil {
		return err
	}
	tp.StartResponse(id)
	_, reply, err := tp.ReadResponse(250)
	tp.EndResponse(id)
	if err != nil {
		return errors.Wrap(err, "EHLO rejected")
	}
	if _, ok := parseEhloExtensions(reply)["STARTTLS"]; !ok {
		return errNoStartTLS
	}
	id, err = tp.Cmd("STARTTLS")
	if err != nil {
		return err
	}
	tp.StartResponse(id)
	_, _, err = tp.ReadResponse(220)
	tp.EndResponse(id)
	if err != nil {
		return errors.Wrap(err, "STARTTLS refused")
	}
	return nil
}

func (s *mqlSmtp) tls() (*mqlTls, error) {
	session, err := s.probe()
	if err != nil {
		return nil, err
	}
	if _, ok := session.extensions["STARTTLS"]; !ok {
		s.Tls.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	socket := s.Socket.Data
	domainName := ""
	if rexUrlDomain.MatchString(socket.Address.Data) {
		domainName = socket.Address.Data
	}
	o, err := CreateResource(s.MqlRuntime, "tls", map[string]*llx.RawData{
		"socket":     llx.ResourceData(socket, "socket"),
		"domainName": llx.StringData(domainName),
		"startTls":   llx.StringData("smtp"),
	})
	if err != nil {
		return nil, err
	}
	return o.(*mqlTls), nil
}

// ehloName is the address literal of the local end of the connection, which
// RFC 5321 4.1.4 allows a client without a resolvable name to send.
func ehloName(local net.Addr) string {
	tcp, ok := local.(*net.TCPAddr)
	if !ok || tcp.IP == nil {
		return "[127.0.0.1]"
	}
	if ip4 := tcp.IP.To4(); ip4 != nil {
		return "[" + ip4.String() + "]"
	}
	return "[IPv6:" + tcp.IP.String() + "]"
}

// parseEhloExtensions reads the EHLO reply text, its lines joined by newlines.
// The first line is the server's name and greeting; every later line is an
// extension keyword and its parameters (RFC 5321 4.1.1.1).
func parseEhloExtensions(reply string) map[string]string {
	res := map[string]string{}
	lines := strings.Split(reply, "\n")
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		keyword, params, _ := strings.Cut(line, " ")
		keyword = strings.ToUpper(keyword)
		// some servers still send the pre-standard AUTH=LOGIN form next to AUTH
		if strings.HasPrefix(keyword, "AUTH=") {
			params = strings.TrimSpace(keyword[len("AUTH="):] + " " + params)
			keyword = "AUTH"
		}
		params = strings.TrimSpace(params)
		if prev, ok := res[keyword]; ok && prev != "" && params != "" {
			params = prev + " " + params
		} else if ok && params == "" {
			params = prev
		}
		res[keyword] = params
	}
	return res
}

// authMechanisms lists the mechanisms of the AUTH extension, uppercased,
// sorted, each once.
func authMechanisms(extensions map[string]string) []string {
	params, ok := extensions["AUTH"]
	if !ok {
		return nil
	}
	seen := map[string]struct{}{}
	res := []string{}
	for _, m := range strings.Fields(params) {
		m = strings.ToUpper(m)
		if _, ok := seen[m]; ok {
			continue
		}
		seen[m] = struct{}{}
		res = append(res, m)
	}
	sort.Strings(res)
	return res
}

func (s *mqlSmtp) banner() (string, error) {
	session, err := s.probe()
	if err != nil {
		return "", err
	}
	return session.banner, nil
}

func (s *mqlSmtp) extensions() (map[string]any, error) {
	session, err := s.probe()
	if err != nil {
		return nil, err
	}
	res := make(map[string]any, len(session.extensions))
	for k, v := range session.extensions {
		res[k] = v
	}
	return res, nil
}

func (s *mqlSmtp) startTlsOffered() (bool, error) {
	session, err := s.probe()
	if err != nil {
		return false, err
	}
	_, ok := session.extensions["STARTTLS"]
	return ok, nil
}

func (s *mqlSmtp) plaintextAuthMechanisms() ([]any, error) {
	session, err := s.probe()
	if err != nil {
		return nil, err
	}
	mechs := authMechanisms(session.extensions)
	res := make([]any, len(mechs))
	for i := range mechs {
		res[i] = mechs[i]
	}
	return res, nil
}
