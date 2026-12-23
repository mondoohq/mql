// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package starttls upgrades a cleartext connection to the point where the next
// byte belongs to TLS (ADR-202612012035). It never authenticates and sends
// nothing that identifies the scanned organization.
package starttls

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	SMTP = "smtp"
	IMAP = "imap"
	POP3 = "pop3"
	LDAP = "ldap"
)

const (
	maxLineBytes = 4096
	maxLines     = 64
	// maxLDAPMessage bounds the content of the LDAP response, whatever form
	// its length is written in. The StartTLS response of OpenLDAP is 14
	// bytes, with a diagnostic message 44.
	maxLDAPMessage = 4096
)

// ErrNotOffered reports that the server answered within its protocol and does
// not offer the upgrade, or refused it. That is a result about the endpoint,
// not a failed scan.
var ErrNotOffered = errors.New("the server does not offer a TLS upgrade")

// ErrRefused reports that the server turned the session away before the
// upgrade was a question: an SMTP greeting or EHLO reply that is not a
// success, such as 421 from a server that limits connections per client or
// 554 from one that rejects the client, an IMAP BYE, or a POP3 -ERR in the
// greeting or before the server closes the connection. It says nothing about
// whether the server offers TLS, so it is never ErrNotOffered. The error
// carries the server's reply.
var ErrRefused = errors.New("the server refused the session")

// ErrMalformed reports a reply that is not valid for the protocol, or one
// that exceeds the bounds of this reader.
var ErrMalformed = errors.New("malformed reply to the TLS upgrade")

// Valid reports whether protocol is a value Negotiate accepts. The empty
// string stands for TLS from the first byte.
func Valid(protocol string) bool {
	switch protocol {
	case "", SMTP, IMAP, POP3, LDAP:
		return true
	}
	return false
}

// Upgrade returns the exchange of protocol as a function for a connection
// hook such as tlsshake.Tester.StartTLS: nil for "", an error for a protocol
// this package does not know.
func Upgrade(protocol string) (func(net.Conn) error, error) {
	if protocol == "" {
		return nil, nil
	}
	if !Valid(protocol) {
		return nil, fmt.Errorf("unknown TLS upgrade protocol %q, must be one of: smtp, imap, pop3, ldap", protocol)
	}
	return func(conn net.Conn) error { return Negotiate(conn, protocol) }, nil
}

// ForPort returns the upgrade protocol conventionally spoken on port, or ""
// for a port that speaks TLS from the first byte (465, 993, 995, 636, 443 and
// every port without a convention). It is a hint for scanners that pick the
// protocol per port; the tls resource upgrades only when it is told to.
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
	}
	return ""
}

// Negotiate runs the cleartext exchange of protocol on conn. When it returns
// nil, the server has agreed to the upgrade and no cleartext byte is left
// unread. The caller sets the deadline of conn. An empty protocol does
// nothing.
func Negotiate(conn net.Conn, protocol string) error {
	switch protocol {
	case "":
		return nil
	case LDAP:
		return negotiateLDAP(conn)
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
		return fmt.Errorf("%w: %s", ErrRefused, smtpReplyText(code, lines))
	}

	if err := send(conn, "EHLO "+EHLOName(conn.LocalAddr())); err != nil {
		return err
	}
	code, lines, err = smtpReply(r)
	if err != nil {
		return err
	}
	if code != "250" {
		return fmt.Errorf("%w: %s", ErrRefused, smtpReplyText(code, lines))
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
