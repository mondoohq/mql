// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package starttls upgrades a cleartext connection to the point where the next
// byte belongs to TLS (ADR-202612012035, ADR-202612231552). It never
// authenticates, and it tells a server nothing about the scanned organization
// beyond the name the server is asked for.
package starttls

import (
	"bufio"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync/atomic"
	"time"
)

const (
	SMTP = "smtp"
	IMAP = "imap"
	POP3 = "pop3"
	LDAP = "ldap"
	// FTP is AUTH TLS on the control connection (RFC 4217).
	FTP = "ftp"
	// XMPP is a client-to-server stream, namespace jabber:client (RFC 6120).
	XMPP = "xmpp"
	// XMPPServer is a server-to-server stream, namespace jabber:server.
	XMPPServer = "xmpp-server"
	// Postgres is the SSLRequest of the PostgreSQL frontend/backend protocol.
	Postgres = "postgres"
)

// Protocols lists the values Negotiate accepts besides the empty string.
var Protocols = []string{SMTP, IMAP, POP3, LDAP, FTP, XMPP, XMPPServer, Postgres}

const (
	maxLineBytes = 4096
	maxLines     = 64
	// maxLDAPMessage bounds the content of the LDAP response, whatever form
	// its length is written in. The StartTLS response of OpenLDAP is 14
	// bytes, with a diagnostic message 44.
	maxLDAPMessage = 4096
	// maxXMPPBytes bounds everything read from an XMPP stream before the
	// handshake: the stream header, the features and the reply to the
	// upgrade. Prosody 13.0.1 sends about 450 bytes.
	maxXMPPBytes = 65536
	// maxPostgresError bounds the error message read after PostgreSQL
	// answers the SSLRequest with an error.
	maxPostgresError = 1024
)

// ErrNotOffered reports that the server answered within its protocol and does
// not offer the upgrade, or refused it. That is a result about the endpoint,
// not a failed scan.
var ErrNotOffered = errors.New("the server does not offer a TLS upgrade")

// ErrRefused reports that the server turned the session away before the
// upgrade was a question: an SMTP greeting or EHLO reply that is not a
// success, such as 421 from a server that limits connections per client or
// 554 from one that rejects the client, an IMAP BYE, a POP3 -ERR in the
// greeting or before the server closes the connection, an FTP greeting that
// is not 220, an XMPP stream error such as host-unknown, or a PostgreSQL
// error message in place of the answer to the SSLRequest. It says nothing
// about whether the server offers TLS, so it is never ErrNotOffered. The
// error carries the server's reply.
var ErrRefused = errors.New("the server refused the session")

// temporaryRefusal is an ErrRefused whose reply code says that a later attempt
// can succeed.
type temporaryRefusal struct{ error }

func (e temporaryRefusal) Unwrap() error { return e.error }

// IsTemporary reports whether err is a refusal that the server marked as
// temporary: a 4xx reply (RFC 5321 section 4.2.1), such as 421 from a server
// that has reached its connection limit. err is an ErrRefused, or wraps the
// textproto.Error of a client that reads the replies with net/textproto.
func IsTemporary(err error) bool {
	var t temporaryRefusal
	if errors.As(err, &t) {
		return true
	}
	var reply *textproto.Error
	return errors.As(err, &reply) && reply.Code/100 == 4
}

// RetryDelays are the waits before Retry connects again. Exim accepts 20
// connections at once by default and counts a closed one for a moment longer,
// so the handshakes of one TLS scan exceed that limit although only a few are
// open at a time. A var so tests can shorten it.
var RetryDelays = []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second}

// Retry calls dial, which connects and starts a session, again after a
// temporary refusal. Once the attempts are used up it sets exhausted: the
// server then refuses for another reason than the caller's own connections,
// and callers that share exhausted stop waiting for it. It may be nil.
func Retry[T any](dial func() (T, error), exhausted *atomic.Bool) (T, error) {
	for _, delay := range RetryDelays {
		conn, err := dial()
		if err == nil || !IsTemporary(err) || (exhausted != nil && exhausted.Load()) {
			return conn, err
		}
		time.Sleep(delay)
	}
	conn, err := dial()
	if exhausted != nil && IsTemporary(err) {
		exhausted.Store(true)
	}
	return conn, err
}

// refusedReply is the ErrRefused for a reply that turns the session away.
func refusedReply(code string, lines []string) error {
	err := fmt.Errorf("%w: %s", ErrRefused, smtpReplyText(code, lines))
	if strings.HasPrefix(code, "4") {
		return temporaryRefusal{err}
	}
	return err
}

// ErrMalformed reports a reply that is not valid for the protocol, or one
// that exceeds the bounds of this reader.
var ErrMalformed = errors.New("malformed reply to the TLS upgrade")

// Valid reports whether protocol is a value Negotiate accepts. The empty
// string stands for TLS from the first byte.
func Valid(protocol string) bool {
	if protocol == "" {
		return true
	}
	for _, p := range Protocols {
		if p == protocol {
			return true
		}
	}
	return false
}

// Options carries what an exchange needs to know besides its protocol.
type Options struct {
	// ServerName is the name the server is addressed by before TLS. Only
	// XMPP uses it, as the "to" of the stream header: an XMPP server answers
	// for the domains it hosts and ends a stream opened for another one.
	// Empty addresses the server by the remote IP of the connection.
	ServerName string
}

// Upgrade returns the exchange of protocol as a function for a connection
// hook such as tlsshake.Tester.StartTLS: nil for "", an error for a protocol
// this package does not know.
func Upgrade(protocol string) (func(net.Conn) error, error) {
	return UpgradeWith(protocol, Options{})
}

// UpgradeWith is Upgrade for an exchange that needs opts.
func UpgradeWith(protocol string, opts Options) (func(net.Conn) error, error) {
	if protocol == "" {
		return nil, nil
	}
	if !Valid(protocol) {
		return nil, fmt.Errorf("unknown TLS upgrade protocol %q, must be one of: %s", protocol, strings.Join(Protocols, ", "))
	}
	return func(conn net.Conn) error { return NegotiateWith(conn, protocol, opts) }, nil
}

// ForPort returns the upgrade protocol conventionally spoken on port, or ""
// for a port that speaks TLS from the first byte (465, 993, 995, 636, 990, 443
// and every port without a convention). It is a hint for scanners that pick
// the protocol per port; the tls resource upgrades only when it is told to.
func ForPort(port int64) string {
	switch port {
	case 25, 587:
		return SMTP
	case 143:
		return IMAP
	case 110:
		return POP3
	case 389:
		return LDAP
	case 21:
		return FTP
	case 5222:
		return XMPP
	case 5269:
		return XMPPServer
	case 5432:
		return Postgres
	}
	return ""
}

// Negotiate runs the cleartext exchange of protocol on conn. When it returns
// nil, the server has agreed to the upgrade and no cleartext byte is left
// unread. The caller sets the deadline of conn. An empty protocol does
// nothing.
func Negotiate(conn net.Conn, protocol string) error {
	return NegotiateWith(conn, protocol, Options{})
}

// NegotiateWith is Negotiate for an exchange that needs opts.
func NegotiateWith(conn net.Conn, protocol string, opts Options) error {
	switch protocol {
	case "":
		return nil
	case LDAP:
		return negotiateLDAP(conn)
	case Postgres:
		return negotiatePostgres(conn)
	case XMPP:
		return negotiateXMPP(conn, xmppClientNamespace, opts.ServerName)
	case XMPPServer:
		return negotiateXMPP(conn, xmppServerNamespace, opts.ServerName)
	}

	r := &lineReader{r: bufio.NewReaderSize(conn, maxLineBytes)}
	var err error
	switch protocol {
	case SMTP:
		err = negotiateSMTP(conn, r)
	case IMAP:
		err = negotiateIMAP(conn, r)
	case POP3:
		err = negotiatePOP3(conn, r)
	case FTP:
		err = negotiateFTP(conn, r)
	default:
		return fmt.Errorf("unknown TLS upgrade protocol %q", protocol)
	}
	if err != nil {
		return err
	}
	// Cleartext after the go-ahead would be read as part of the TLS session.
	if n := r.r.Buffered(); n != 0 {
		return fmt.Errorf("%w: %d bytes follow the go-ahead", ErrMalformed, n)
	}
	return nil
}

type lineReader struct {
	r *bufio.Reader
}

// line reads one CRLF or LF terminated line of at most maxLineBytes.
func (l *lineReader) line() (string, error) {
	b, err := l.r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", fmt.Errorf("%w: line longer than %d bytes", ErrMalformed, maxLineBytes)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func send(conn net.Conn, cmd string) error {
	_, err := io.WriteString(conn, cmd+"\r\n")
	return err
}

// smtpReply reads one SMTP reply (RFC 5321 section 4.2): lines "NNN-text"
// followed by a last line "NNN text" or "NNN".
func smtpReply(r *lineReader) (code string, lines []string, err error) {
	for range maxLines {
		l, err := r.line()
		if err != nil {
			return "", nil, err
		}
		if len(l) < 3 || !isDigits(l[:3]) || (len(l) > 3 && l[3] != ' ' && l[3] != '-') {
			return "", nil, fmt.Errorf("%w: not an SMTP reply line", ErrMalformed)
		}
		if code != "" && l[:3] != code {
			return "", nil, fmt.Errorf("%w: SMTP reply changes its code", ErrMalformed)
		}
		code = l[:3]
		text := ""
		if len(l) > 4 {
			text = l[4:]
		}
		lines = append(lines, text)
		if len(l) == 3 || l[3] == ' ' {
			return code, lines, nil
		}
	}
	return "", nil, fmt.Errorf("%w: SMTP reply longer than %d lines", ErrMalformed, maxLines)
}

// EHLOName is the address literal of the local end of the connection, which
// RFC 5321 4.1.4 allows a client without a resolvable name to send.
func EHLOName(local net.Addr) string {
	tcp, ok := local.(*net.TCPAddr)
	if !ok || tcp.IP == nil {
		return "[127.0.0.1]"
	}
	if ip4 := tcp.IP.To4(); ip4 != nil {
		return "[" + ip4.String() + "]"
	}
	return "[IPv6:" + tcp.IP.String() + "]"
}

// maxReplyText bounds the server text an error carries.
const maxReplyText = 200

// replyText bounds a server line for an error message.
func replyText(text string) string {
	text = strings.TrimSpace(text)
	// Server text from a binary or XML exchange may carry anything.
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return ' '
		}
		return r
	}, text)
	if len(text) > maxReplyText {
		text = text[:maxReplyText] + "..."
	}
	return text
}

// smtpReplyText is a reply as one line for an error message: the code and the
// text of its lines.
func smtpReplyText(code string, lines []string) string {
	return replyText(code + " " + strings.Join(lines, " "))
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func negotiateSMTP(conn net.Conn, r *lineReader) error {
	code, lines, err := smtpReply(r)
	if err != nil {
		return err
	}
	if code != "220" {
		return refusedReply(code, lines)
	}

	if err := send(conn, "EHLO "+EHLOName(conn.LocalAddr())); err != nil {
		return err
	}
	code, lines, err = smtpReply(r)
	if err != nil {
		return err
	}
	if code != "250" {
		return refusedReply(code, lines)
	}
	offered := false
	// The first line is the server's name, the rest are keywords.
	for _, l := range lines[1:] {
		kw, _, _ := strings.Cut(l, " ")
		if strings.EqualFold(kw, "STARTTLS") {
			offered = true
		}
	}
	if !offered {
		return ErrNotOffered
	}

	if err := send(conn, "STARTTLS"); err != nil {
		return err
	}
	code, lines, err = smtpReply(r)
	if err != nil {
		return err
	}
	if code != "220" {
		// The server listed STARTTLS and then refused the command.
		return fmt.Errorf("%w: %s", ErrNotOffered, smtpReplyText(code, lines))
	}
	return nil
}

// imapCapabilities returns the capabilities of an untagged line that carries
// them, either "* CAPABILITY a b" or "* OK [CAPABILITY a b] text".
func imapCapabilities(line string) []string {
	upper := strings.ToUpper(line)
	if rest, ok := strings.CutPrefix(upper, "* CAPABILITY "); ok {
		return strings.Fields(rest)
	}
	if i := strings.Index(upper, "[CAPABILITY "); i >= 0 {
		rest := upper[i+len("[CAPABILITY "):]
		if j := strings.IndexByte(rest, ']'); j >= 0 {
			return strings.Fields(rest[:j])
		}
	}
	return nil
}

func hasWord(words []string, w string) bool {
	for _, x := range words {
		if x == w {
			return true
		}
	}
	return false
}

// imapTagged reads until the reply tagged with tag and returns its status
// word and the untagged lines before it.
func imapTagged(r *lineReader, tag string) (status string, untagged []string, err error) {
	for range maxLines {
		l, err := r.line()
		if err != nil {
			return "", nil, err
		}
		if rest, ok := strings.CutPrefix(l, tag+" "); ok {
			status, _, _ = strings.Cut(rest, " ")
			return strings.ToUpper(status), untagged, nil
		}
		// BYE ends the session whatever command is open (RFC 9051 7.1.5).
		if isIMAPBye(l) {
			return "", nil, fmt.Errorf("%w: %s", ErrRefused, replyText(l))
		}
		if !strings.HasPrefix(l, "* ") && !strings.HasPrefix(l, "+ ") {
			return "", nil, fmt.Errorf("%w: not an IMAP response line", ErrMalformed)
		}
		untagged = append(untagged, l)
	}
	return "", nil, fmt.Errorf("%w: IMAP reply longer than %d lines", ErrMalformed, maxLines)
}

func isIMAPBye(line string) bool {
	upper := strings.ToUpper(line)
	return upper == "* BYE" || strings.HasPrefix(upper, "* BYE ")
}

func negotiateIMAP(conn net.Conn, r *lineReader) error {
	greeting, err := r.line()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(greeting, "* ") {
		return fmt.Errorf("%w: not an IMAP greeting", ErrMalformed)
	}
	if isIMAPBye(greeting) {
		return fmt.Errorf("%w: %s", ErrRefused, replyText(greeting))
	}
	if !strings.HasPrefix(strings.ToUpper(greeting), "* OK") {
		// PREAUTH: no upgrade is possible on this connection.
		return ErrNotOffered
	}

	caps := imapCapabilities(greeting)
	if caps == nil {
		if err := send(conn, "a1 CAPABILITY"); err != nil {
			return err
		}
		status, untagged, err := imapTagged(r, "a1")
		if err != nil {
			return err
		}
		if status != "OK" {
			return ErrNotOffered
		}
		for _, l := range untagged {
			caps = append(caps, imapCapabilities(l)...)
		}
	}
	if !hasWord(caps, "STARTTLS") {
		return ErrNotOffered
	}

	if err := send(conn, "a2 STARTTLS"); err != nil {
		return err
	}
	status, _, err := imapTagged(r, "a2")
	if err != nil {
		return err
	}
	if status != "OK" {
		// The server listed STARTTLS and then refused the command.
		return fmt.Errorf("%w: a2 %s", ErrNotOffered, status)
	}
	return nil
}

// pop3Status reads a status line, reports whether it is +OK, and returns the
// line.
func pop3Status(r *lineReader) (bool, string, error) {
	l, err := r.line()
	if err != nil {
		return false, "", err
	}
	switch {
	case strings.HasPrefix(l, "+OK"):
		return true, l, nil
	case strings.HasPrefix(l, "-ERR"):
		return false, l, nil
	}
	return false, "", fmt.Errorf("%w: not a POP3 status line", ErrMalformed)
}

func negotiatePOP3(conn net.Conn, r *lineReader) error {
	ok, line, err := pop3Status(r)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: %s", ErrRefused, replyText(line))
	}

	if err := send(conn, "CAPA"); err != nil {
		return err
	}
	ok, capaErr, err := pop3Status(r)
	if err != nil {
		return err
	}
	// CAPA is optional (RFC 2449). A server without it may still know STLS,
	// so only a capability list that leaves STLS out settles the question.
	if ok {
		offered, done := false, false
		for range maxLines {
			l, err := r.line()
			if err != nil {
				return err
			}
			if l == "." {
				done = true
				break
			}
			if strings.EqualFold(l, "STLS") {
				offered = true
			}
		}
		if !done {
			return fmt.Errorf("%w: POP3 capability list longer than %d lines", ErrMalformed, maxLines)
		}
		if !offered {
			return ErrNotOffered
		}
	}

	// A server that answered CAPA with -ERR and then closed the connection did
	// not reject the command, it ended the session: Dovecot sends
	// "-ERR Connection queue full" that way. The -ERR is then the reason.
	closed := func(err error) error {
		var timeout net.Error
		if ok || (errors.As(err, &timeout) && timeout.Timeout()) {
			return err
		}
		return fmt.Errorf("%w: %s", ErrRefused, replyText(capaErr))
	}
	if err := send(conn, "STLS"); err != nil {
		return closed(err)
	}
	stls, line, err := pop3Status(r)
	if err != nil {
		if errors.Is(err, ErrMalformed) {
			return err
		}
		return closed(err)
	}
	if !stls {
		// The server refused the command, whether or not it listed STLS.
		return fmt.Errorf("%w: %s", ErrNotOffered, replyText(line))
	}
	return nil
}

// ldapStartTLSRequest is LDAPMessage{ messageID 1, extendedReq [APPLICATION 23]
// { requestName [0] "1.3.6.1.4.1.1466.20037" } } (RFC 4511 section 4.14.1).
var ldapStartTLSRequest = []byte{
	0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16,
	'1', '.', '3', '.', '6', '.', '1', '.', '4', '.', '1', '.',
	'1', '4', '6', '6', '.', '2', '0', '0', '3', '7',
}

// maxBERLengthOctets is the longest long-form length this reader decodes: four
// octets after the first, as in "30 84 00 00 00 20". X.690 lets an encoder
// pick any long form, also for a value that fits the short form, and LDAP
// (RFC 4511 section 5.1) only rules out the indefinite form. Four octets
// cover every length an LDAP message can have here; the value they encode is
// still bounded by the caller.
const maxBERLengthOctets = 4

// berLongLength decodes the octets of a long-form length. It stops at the
// first octet that takes the value over max, so the result cannot overflow.
func berLongLength(octets []byte, max int) (length int, ok bool) {
	for _, o := range octets {
		length = length<<8 | int(o)
		if length > max {
			return 0, false
		}
	}
	return length, true
}

// berLengthOctets returns how many octets follow the first length octet
// first: none for the short form, one to maxBERLengthOctets for the long
// form. The indefinite form (0x80) and longer long forms are errors.
func berLengthOctets(first byte) (int, error) {
	if first < 0x80 {
		return 0, nil
	}
	n := int(first & 0x7f)
	if n == 0 {
		return 0, fmt.Errorf("%w: indefinite BER length", ErrMalformed)
	}
	if n > maxBERLengthOctets {
		return 0, fmt.Errorf("%w: BER length of %d octets, at most %d are read", ErrMalformed, n, maxBERLengthOctets)
	}
	return n, nil
}

// berLength reads a definite BER length of at most max.
func berLength(r io.Reader, max int) (int, error) {
	var b [maxBERLengthOctets]byte
	if _, err := io.ReadFull(r, b[:1]); err != nil {
		return 0, err
	}
	n, err := berLengthOctets(b[0])
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return int(b[0]), nil
	}
	if _, err := io.ReadFull(r, b[:n]); err != nil {
		return 0, err
	}
	length, ok := berLongLength(b[:n], max)
	if !ok {
		return 0, fmt.Errorf("%w: LDAP message longer than %d bytes", ErrMalformed, max)
	}
	return length, nil
}

// berElement splits the first element with a single-byte tag off b.
func berElement(b []byte) (tag byte, value, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, fmt.Errorf("%w: truncated LDAP element", ErrMalformed)
	}
	tag = b[0]
	n, err := berLengthOctets(b[1])
	if err != nil {
		return 0, nil, nil, err
	}
	length, off := int(b[1]), 2
	if n > 0 {
		if len(b) < 2+n {
			return 0, nil, nil, fmt.Errorf("%w: truncated LDAP element", ErrMalformed)
		}
		off = 2 + n
		var ok bool
		// No element can be longer than what is left of the message.
		if length, ok = berLongLength(b[2:off], len(b)-off); !ok {
			return 0, nil, nil, fmt.Errorf("%w: truncated LDAP element", ErrMalformed)
		}
	}
	if len(b) < off+length {
		return 0, nil, nil, fmt.Errorf("%w: truncated LDAP element", ErrMalformed)
	}
	return tag, b[off : off+length], b[off+length:], nil
}

func negotiateLDAP(conn net.Conn) error {
	if _, err := conn.Write(ldapStartTLSRequest); err != nil {
		return err
	}

	// Read exactly one LDAPMessage, so no byte after it is consumed.
	var tag [1]byte
	if _, err := io.ReadFull(conn, tag[:]); err != nil {
		return err
	}
	if tag[0] != 0x30 {
		return fmt.Errorf("%w: not an LDAP message", ErrMalformed)
	}
	length, err := berLength(conn, maxLDAPMessage)
	if err != nil {
		return err
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}

	t, id, rest, err := berElement(body)
	if err != nil {
		return err
	}
	if t != 0x02 || len(id) != 1 || id[0] != 1 {
		return fmt.Errorf("%w: LDAP response is not for message 1", ErrMalformed)
	}
	// extendedResp is [APPLICATION 24], constructed.
	t, resp, _, err := berElement(rest)
	if err != nil {
		return err
	}
	if t != 0x78 {
		return fmt.Errorf("%w: not an LDAP extended response", ErrMalformed)
	}
	t, code, _, err := berElement(resp)
	if err != nil {
		return err
	}
	if t != 0x0a || len(code) != 1 {
		return fmt.Errorf("%w: LDAP response has no result code", ErrMalformed)
	}
	if code[0] != 0 {
		return ErrNotOffered
	}
	return nil
}

// ftpReply reads one FTP reply (RFC 959 section 4.2): a line "NNN text", or
// "NNN-text" followed by any lines and closed by a line that starts with
// "NNN ". The lines in between need not carry the code.
func ftpReply(r *lineReader) (code string, lines []string, err error) {
	first, err := r.line()
	if err != nil {
		return "", nil, err
	}
	if len(first) < 3 || !isDigits(first[:3]) || (len(first) > 3 && first[3] != ' ' && first[3] != '-') {
		return "", nil, fmt.Errorf("%w: not an FTP reply line", ErrMalformed)
	}
	code = first[:3]
	lines = append(lines, strings.TrimSpace(first[3:]))
	if len(first) == 3 || first[3] == ' ' {
		return code, lines, nil
	}
	lines[0] = strings.TrimSpace(first[4:])
	for range maxLines {
		l, err := r.line()
		if err != nil {
			return "", nil, err
		}
		if l == code || strings.HasPrefix(l, code+" ") {
			return code, append(lines, strings.TrimSpace(l[3:])), nil
		}
		lines = append(lines, strings.TrimSpace(l))
	}
	return "", nil, fmt.Errorf("%w: FTP reply longer than %d lines", ErrMalformed, maxLines)
}

// negotiateFTP asks for TLS on the control connection (RFC 4217 section 4).
// It does not ask FEAT first: FEAT is optional, and AUTH is allowed before a
// login. Only the control connection is upgraded; data connections are
// opened after a login, which this package never attempts.
func negotiateFTP(conn net.Conn, r *lineReader) error {
	code, lines, err := ftpReply(r)
	if err != nil {
		return err
	}
	if code != "220" {
		// 120 announces a delay, 421 a server that takes no session.
		return refusedReply(code, lines)
	}

	if err := send(conn, "AUTH TLS"); err != nil {
		return err
	}
	code, lines, err = ftpReply(r)
	if err != nil {
		return err
	}
	switch code {
	case "234":
		return nil
	case "421":
		// The server ends the session, which says nothing about AUTH.
		return refusedReply(code, lines)
	}
	// 500, 502, 504, 530, 534 and 431: AUTH or TLS is unknown, switched off
	// or not available.
	return fmt.Errorf("%w: %s", ErrNotOffered, smtpReplyText(code, lines))
}

const (
	xmppClientNamespace  = "jabber:client"
	xmppServerNamespace  = "jabber:server"
	xmppStreamsNamespace = "http://etherx.jabber.org/streams"
	xmppTLSNamespace     = "urn:ietf:params:xml:ns:xmpp-tls"
	xmppStartTLS         = "<starttls xmlns='" + xmppTLSNamespace + "'/>"
)

// XMPPStreamHeader is the stream header this package opens an XMPP stream
// with: namespace is jabber:client or jabber:server, to the domain the
// server is asked for. It carries no "from", so it names no account and no
// sending domain.
func XMPPStreamHeader(namespace, to string) string {
	var b strings.Builder
	b.WriteString("<?xml version='1.0'?><stream:stream xmlns='")
	b.WriteString(namespace)
	b.WriteString("' xmlns:stream='" + xmppStreamsNamespace + "' to='")
	_ = xml.EscapeText(&b, []byte(to))
	b.WriteString("' version='1.0'>")
	return b.String()
}

// xmppTo is the domain an XMPP stream is opened for: serverName, else the
// remote IP of the connection (RFC 6120 section 4.7.2 wants a "to", and an
// IPv6 address goes in brackets).
func xmppTo(serverName string, remote net.Addr) string {
	if serverName != "" {
		return serverName
	}
	tcp, ok := remote.(*net.TCPAddr)
	if !ok || tcp.IP == nil {
		return "localhost"
	}
	if ip4 := tcp.IP.To4(); ip4 != nil {
		return ip4.String()
	}
	return "[" + tcp.IP.String() + "]"
}

// xmppStream reads the server's side of an XMPP stream. The XML decoder
// takes one byte at a time from it, so it never holds a byte past the
// element it returned, and the stream is bounded to maxXMPPBytes.
type xmppStream struct {
	r     *bufio.Reader
	d     *xml.Decoder
	n     int
	ioErr error
}

func newXMPPStream(conn net.Conn) *xmppStream {
	x := &xmppStream{r: bufio.NewReaderSize(conn, maxLineBytes)}
	x.d = xml.NewDecoder(x)
	return x
}

var errXMPPTooLong = fmt.Errorf("%w: XMPP stream longer than %d bytes before TLS", ErrMalformed, maxXMPPBytes)

// ReadByte makes xmppStream an io.ByteReader, which keeps the XML decoder
// from buffering on its own.
func (x *xmppStream) ReadByte() (byte, error) {
	if x.ioErr != nil {
		return 0, x.ioErr
	}
	if x.n >= maxXMPPBytes {
		x.ioErr = errXMPPTooLong
		return 0, x.ioErr
	}
	b, err := x.r.ReadByte()
	if err != nil {
		x.ioErr = err
		return 0, err
	}
	x.n++
	return b, nil
}

func (x *xmppStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b, err := x.ReadByte()
	if err != nil {
		return 0, err
	}
	p[0] = b
	return 1, nil
}

// fail maps an error of the XML decoder: what the connection or the bound
// reported stays what it is, everything else is XML that is not well formed.
func (x *xmppStream) fail(err error) error {
	if x.ioErr != nil {
		return x.ioErr
	}
	return fmt.Errorf("%w: not an XMPP stream: %s", ErrMalformed, replyText(err.Error()))
}

// open checks that the reply starts like XML at all. A server of another
// protocol greets with a text line, and the XML decoder would wait for a "<"
// until the deadline.
func (x *xmppStream) open() error {
	for {
		b, err := x.ReadByte()
		if err != nil {
			return err
		}
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		case '<':
			x.n--
			return x.r.UnreadByte()
		}
		return fmt.Errorf("%w: not an XMPP stream", ErrMalformed)
	}
}

// element returns the next start tag on the stream. The end of the stream is
// the server closing it.
func (x *xmppStream) element() (xml.StartElement, error) {
	for {
		tok, err := x.d.Token()
		if err != nil {
			return xml.StartElement{}, x.fail(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.EndElement:
			return xml.StartElement{}, fmt.Errorf("%w: the server closed the XMPP stream", ErrRefused)
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return xml.StartElement{}, fmt.Errorf("%w: text between XMPP stream elements", ErrMalformed)
			}
		}
	}
}

func (x *xmppStream) skip() error {
	if err := x.d.Skip(); err != nil {
		return x.fail(err)
	}
	return nil
}

func isXMPP(e xml.StartElement, space, local string) bool {
	return e.Name.Space == space && e.Name.Local == local
}

// streamError reads the rest of a <stream:error/> and returns it as
// ErrRefused with the condition and the server's text (RFC 6120 section 4.9).
func (x *xmppStream) streamError() error {
	condition, text := "", ""
	depth := 0
	for {
		tok, err := x.d.Token()
		if err != nil {
			if condition != "" {
				break
			}
			return x.fail(err)
		}
		done := false
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 && t.Name.Local != "text" && condition == "" {
				condition = t.Name.Local
			}
			if depth == 1 && t.Name.Local == "text" {
				var s string
				if err := x.d.DecodeElement(&s, &t); err == nil {
					text = s
				}
				depth--
			}
		case xml.EndElement:
			depth--
			done = depth < 0
		}
		if done {
			break
		}
	}
	msg := "XMPP stream error"
	if condition != "" {
		msg += " " + condition
	}
	if text != "" {
		msg += ": " + text
	}
	return fmt.Errorf("%w: %s", ErrRefused, replyText(msg))
}

// negotiateXMPP opens a stream for the server name, reads the stream
// features and asks for STARTTLS when they offer it (RFC 6120 section 5).
// namespace selects a client-to-server or a server-to-server stream.
func negotiateXMPP(conn net.Conn, namespace, serverName string) error {
	if _, err := io.WriteString(conn, XMPPStreamHeader(namespace, xmppTo(serverName, conn.RemoteAddr()))); err != nil {
		return err
	}
	x := newXMPPStream(conn)
	if err := x.open(); err != nil {
		return err
	}

	header, err := x.element()
	if err != nil {
		return err
	}
	if !isXMPP(header, xmppStreamsNamespace, "stream") {
		return fmt.Errorf("%w: not an XMPP stream header", ErrMalformed)
	}

	// The first element is the features, or the error that ends the stream:
	// host-unknown for a domain the server does not host.
	first, err := x.element()
	if err != nil {
		return err
	}
	if isXMPP(first, xmppStreamsNamespace, "error") {
		return x.streamError()
	}
	if !isXMPP(first, xmppStreamsNamespace, "features") {
		return fmt.Errorf("%w: XMPP stream does not start with its features", ErrMalformed)
	}
	offered := false
	for {
		tok, err := x.d.Token()
		if err != nil {
			return x.fail(err)
		}
		if _, end := tok.(xml.EndElement); end {
			break
		}
		if feature, ok := tok.(xml.StartElement); ok {
			if isXMPP(feature, xmppTLSNamespace, "starttls") {
				offered = true
			}
			if err := x.skip(); err != nil {
				return err
			}
		}
	}
	if !offered {
		return ErrNotOffered
	}

	if _, err := io.WriteString(conn, xmppStartTLS); err != nil {
		return err
	}
	reply, err := x.element()
	if err != nil {
		return err
	}
	switch {
	case isXMPP(reply, xmppTLSNamespace, "proceed"):
		if err := x.skip(); err != nil {
			return err
		}
	case isXMPP(reply, xmppTLSNamespace, "failure"):
		// The server listed STARTTLS and then refused the command.
		return fmt.Errorf("%w: the server answered <failure/>", ErrNotOffered)
	case isXMPP(reply, xmppStreamsNamespace, "error"):
		return x.streamError()
	default:
		return fmt.Errorf("%w: not an XMPP reply to STARTTLS", ErrMalformed)
	}
	// Cleartext after <proceed/> would be read as part of the TLS session.
	if n := x.r.Buffered(); n != 0 {
		return fmt.Errorf("%w: %d bytes follow the go-ahead", ErrMalformed, n)
	}
	return nil
}

// postgresSSLRequest is the SSLRequest message: its length, 8, and the
// request code 80877103 (1234 in the upper and 5679 in the lower 16 bits).
var postgresSSLRequest = []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

// negotiatePostgres sends the SSLRequest and reads the single byte the
// server answers with: S to go on with TLS, N when it has no TLS.
//
// It reads that one byte from the connection and nothing more. A reader
// that takes more would hold bytes somebody injected behind the S outside of
// TLS and could process them as if they had arrived inside it, the flaw of
// CVE-2021-23214 (server) and CVE-2021-23222 (libpq). Whatever follows S
// stays on the connection for the TLS handshake, which fails on anything
// that is not a TLS record.
func negotiatePostgres(conn net.Conn) error {
	if _, err := conn.Write(postgresSSLRequest); err != nil {
		return err
	}
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return err
	}
	switch b[0] {
	case 'S':
		return nil
	case 'N':
		return ErrNotOffered
	case 'E':
		// An error message in place of the answer. PostgreSQL documents it
		// for a server that predates SSL support; the byte itself does not
		// say why the server sent it, so it is reported with the server's
		// message and not as a statement about TLS.
		return fmt.Errorf("%w: PostgreSQL error: %s", ErrRefused, postgresError(conn))
	}
	return fmt.Errorf("%w: not a PostgreSQL reply to SSLRequest", ErrMalformed)
}

// postgresError reads the error message that follows the byte E, as far as
// the server sends it, and returns its text. Protocol 3 sends a length and
// fields, each a type byte and a string; older servers send one string.
func postgresError(r io.Reader) string {
	buf := make([]byte, maxPostgresError)
	n, _ := io.ReadFull(r, buf[:4])
	if n < 4 {
		return postgresString(buf[:n])
	}
	if length := int(binary.BigEndian.Uint32(buf[:4])); length >= 4 && length <= len(buf) {
		n, _ = io.ReadFull(r, buf[4:length])
		fields := buf[4 : 4+n]
		severity, message := "", ""
		for len(fields) > 1 {
			kind, value := fields[0], postgresString(fields[1:])
			switch kind {
			case 'S':
				severity = value
			case 'M':
				message = value
			}
			end := strings.IndexByte(string(fields[1:]), 0)
			if end < 0 {
				break
			}
			fields = fields[1+end+1:]
		}
		if severity != "" && message != "" {
			return severity + ": " + message
		}
		return message
	}
	// One string that ends with a zero byte or with the connection.
	for n < len(buf) && buf[n-1] != 0 {
		if _, err := io.ReadFull(r, buf[n:n+1]); err != nil {
			break
		}
		n++
	}
	return postgresString(buf[:n])
}

// postgresString is b up to its first zero byte.
func postgresString(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(string(b))
}
