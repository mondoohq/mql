// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/tls"
	"crypto/x509"
	"maps"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/core/resources/regex"
	"go.mondoo.com/mql/providers/network/connection"
	"go.mondoo.com/mql/providers/network/resources/certificates"
	"go.mondoo.com/mql/providers/network/resources/tlsshake"
	"go.mondoo.com/mql/providers/network/resources/tlsshake/starttls"
	"go.mondoo.com/mql/types"
)

var reTarget = regexp.MustCompile(`([^/:]+?)(:\d+)?$`)

// splitTarget takes a target such as example.com:443, tcp://10.0.0.1:443 or
// [2001:db8::1]:443 apart. port is empty when the target names none, and ok is
// false when the target names no address. The scheme is dropped: every TLS
// connection here is made over TCP, so it carries nothing the caller needs.
func splitTarget(target string) (address, port string, ok bool) {
	if _, rest, found := strings.Cut(target, "://"); found {
		target = rest
	}
	if net.ParseIP(target) != nil {
		return target, "", true
	}
	if strings.HasPrefix(target, "[") {
		host, rest, found := strings.Cut(target[1:], "]")
		if !found || net.ParseIP(host) == nil {
			return "", "", false
		}
		if rest == "" {
			return host, "", true
		}
		port, found = strings.CutPrefix(rest, ":")
		return host, port, found && port != ""
	}
	m := reTarget.FindStringSubmatch(target)
	if len(m) == 0 {
		return "", "", false
	}
	return m[1], strings.TrimPrefix(m[2], ":"), true
}

var rexUrlDomain = regexp.MustCompile(regex.UrlDomain)

var DefaultDialerTimeout = tlsshake.DefaultTimeout

// Returns the connection's port adjusted for TLS.
// If no port is set, we estimate what it might be from the scheme.
// If that doesn't help, we set it to 443.
func connTlsPort(conn *connection.HostConnection) int64 {
	if conn.Conf.Port != 0 {
		return int64(conn.Conf.Port)
	}

	if conn.Conf.Runtime == "" {
		return 443
	}

	port := CommonPorts[conn.Conf.Runtime]
	if port == 0 {
		return 443
	}
	return int64(port)
}

func initTls(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// a connection is implicit TLS unless its creator names the protocol that
	// upgrades it (smtp.tls does, and so can a query: tls("host:143", startTls: "imap"))
	if v, ok := args["startTls"]; !ok {
		args["startTls"] = llx.StringData("")
	} else if protocol, _ := v.Value.(string); !starttls.Valid(protocol) {
		return nil, nil, errors.New("startTls must be one of: " + strings.Join(starttls.Protocols, ", "))
	}

	// if the socket is set already, we have nothing else to do
	if _, ok := args["socket"]; ok {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.HostConnection)
	port := connTlsPort(conn)

	if target, ok := args["target"]; ok {
		address, targetPort, ok := splitTarget(target.Value.(string))
		if !ok {
			return nil, nil, errors.New("target must be provided in the form of: tcp://target:port, udp://target:port, or target:port (defaults to tcp)")
		}

		proto := "tcp"
		// If the port is set as part of the target string, try to parse it
		// from here.
		if targetPort != "" {
			rawPort, err := strconv.ParseUint(targetPort, 10, 64)
			if err != nil {
				return nil, nil, errors.New("failed to parse port: " + targetPort)
			}
			port = int64(rawPort)
		}

		domainName := ""
		if rexUrlDomain.MatchString(address) {
			domainName = address
		}

		socket, err := CreateResource(runtime, "socket", map[string]*llx.RawData{
			"protocol": llx.StringData(proto),
			"port":     llx.IntData(port),
			"address":  llx.StringData(address),
		})
		if err != nil {
			return nil, nil, err
		}

		args["socket"] = llx.ResourceData(socket, "socket")
		args["domainName"] = llx.StringData(domainName)
		delete(args, "target")

	} else {
		socket, err := CreateResource(runtime, "socket", map[string]*llx.RawData{
			"protocol": llx.StringData("tcp"),
			"port":     llx.IntData(port),
			"address":  llx.StringData(conn.Conf.Host),
		})
		if err != nil {
			return nil, nil, err
		}

		args["socket"] = llx.ResourceData(socket, "socket")
		args["domainName"] = llx.StringData(conn.ServerName())
	}

	return args, nil, nil
}

type mqlTlsInternal struct {
	// This mutex is used to protect the tls resource from doing multiple detections at once
	lock sync.Mutex
	// we only detect once if the a socket is running on TLS or not, once the detection runs,
	// this boolean gets set and tells other functions if the socket has tls enabled or not
	tlsEnabled *bool
	// if the socket has TLS enabled, this tester will have findings, ciphers and versions
	tester *tlsshake.Tester
	// during TLS detection, if we find any issue, we record it here
	Error error
	// cached stdlib TLS connection state for negotiated* fields
	connState *tls.ConnectionState
	// handshake13 caches readTLS13Handshake, which certificates and the
	// negotiated parameters share.
	handshake13     *tlsshake.Handshake13
	handshake13Err  error
	handshake13Done bool
	connStateErr    error
	connStateDone   bool
}

// id carries the domain name when it is not the socket's own address: one host
// probed for several names keeps one result per name. A target
// dialed by its own name keeps the id it always had.
func (s *mqlTls) id() (string, error) {
	id := "tls+" + s.Socket.Data.__id
	if s.DomainName.Data != "" && s.DomainName.Data != s.Socket.Data.Address.Data {
		id += "+" + s.DomainName.Data
	}
	// a STARTTLS connection is a different handshake from implicit TLS on the
	// same socket
	if s.StartTls.Data != "" {
		id += "+starttls=" + s.StartTls.Data
	}
	return id, nil
}

// withChainRevocations returns known plus a determination for every certificate
// in chain that it does not already cover.
//
// The result is a copy: known belongs to the handshake tester and is read by
// other fields, so it must not be written through.
//
// Only certificates with an issuer below them in the chain are checked. The last
// one is a trust anchor, and its revocation is not a question its own chain can
// answer.
func withChainRevocations(known map[string]*tlsshake.Revocation, chain []*x509.Certificate) map[string]*tlsshake.Revocation {
	res := make(map[string]*tlsshake.Revocation, len(known)+len(chain))
	maps.Copy(res, known)

	for i := 0; i+1 < len(chain); i++ {
		key := string(chain[i].Signature)
		if _, ok := res[key]; ok {
			continue
		}

		determined, revocation, err := tlsshake.CheckRevocation(chain[i], chain[i+1])
		if !determined {
			log.Debug().
				Str("subject", chain[i].Subject.CommonName).
				Err(err).
				Msg("network.tls> revocation status could not be determined")
			continue
		}
		res[key] = revocation
	}

	return res
}

// revocationFields maps a revocation lookup onto the three fields that report
// it.
//
// There are three states, not two. An entry in the map means the check ran: nil
// says the certificate is good, non-nil says it is revoked. No entry means
// nothing was determined - the certificate names no OCSP responder and no CRL,
// or none of them could be reached - and that must not be reported as "not
// revoked". Leaving isRevoked at its zero value is what made an unchecked
// certificate, and a genuinely revoked one whose issuer has retired OCSP, both
// read as good.
func revocationFields(revocations map[string]*tlsshake.Revocation, cert *x509.Certificate) (
	isRevoked *llx.RawData, revokedAt *llx.RawData, revocationChecked *llx.RawData,
) {
	revocation, ok := revocations[string(cert.Signature)]
	if !ok {
		return llx.NilData, llx.NilData, llx.BoolFalse
	}
	if revocation == nil {
		return llx.BoolFalse, llx.NilData, llx.BoolTrue
	}
	return llx.BoolTrue, llx.TimeData(revocation.At), llx.BoolTrue
}

func parseCertificates(runtime *plugin.Runtime, certificateList []*x509.Certificate, revocations map[string]*tlsshake.Revocation) ([]any, []string, error) {
	res := make([]any, len(certificateList))
	errors := []string{}

	verified := chainVerified(certificateList, nil)
	if len(certificateList) != 0 && !verified {
		errors = append(errors, "Failed to verify certificate chain for "+certificateList[0].Subject.String())
	}

	for i := range certificateList {
		cert := certificateList[i]

		isRevoked, revokedAt, revocationChecked := revocationFields(revocations, cert)

		pem, err := certificates.EncodeCertAsPEM(cert)

		if err != nil {
			return nil, nil, err
		}

		raw, err := CreateResource(runtime, "certificate", map[string]*llx.RawData{
			"pem": llx.StringData(string(pem)),
			// NOTE: if we do not set the hash here, it will generate the cache content before we can store it
			// we are using the hashes for the id, therefore it is required during creation
			"fingerprints":      llx.MapData(certificates.Fingerprints(cert), types.String),
			"isRevoked":         isRevoked,
			"revokedAt":         revokedAt,
			"revocationChecked": revocationChecked,
			"isVerified":        llx.BoolData(verified),
		})
		if err != nil {
			return nil, nil, err
		}

		// store parsed object with resource
		mqlCert := raw.(*mqlCertificate)
		mqlCert.cert = plugin.TValue[*x509.Certificate]{Data: cert, State: plugin.StateIsSet}

		res[i] = mqlCert
	}

	return res, errors, nil
}

func (s *mqlTls) params(socket *mqlSocket, domainName string) (map[string]any, error) {
	enabled, err := s.TLSEnabled(socket, domainName)
	if err != nil {
		return nil, err
	}

	if !enabled {
		return nil, nil
	}

	s.lock.Lock()
	defer s.lock.Unlock()

	res := map[string]any{}
	findings := s.tester.Findings

	lists := map[string][]string{
		"errors": findings.Errors,
	}
	for field, data := range lists {
		v := make([]any, len(data))
		for i := range data {
			v[i] = data[i]
		}
		res[field] = v
	}

	maps := map[string]map[string]bool{
		"versions":         findings.Versions,
		"ciphers":          findings.Ciphers,
		"extensions":       findings.Extensions,
		"groups":           findings.Groups,
		"tls12Groups":      findings.TLS12Groups,
		"signatureSchemes": findings.SignatureSchemes,
	}
	for field, data := range maps {
		v := make(map[string]any, len(data))
		for k, vv := range data {
			v[k] = vv
		}
		res[field] = v
	}

	if findings.NegotiatedGroup != "" {
		res["negotiatedGroup"] = findings.NegotiatedGroup
	}
	if findings.DHParameterBits > 0 {
		res["dhParameterBits"] = int64(findings.DHParameterBits)
	}
	if findings.TLS12SignatureScheme != "" {
		res["tls12SignatureScheme"] = findings.TLS12SignatureScheme
	}

	return res, nil
}

func (s *mqlTls) versions(params any) ([]any, error) {
	paramsM, ok := params.(map[string]any)
	// only happens in case of unexpected errors or null
	if !ok {
		s.Versions.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	return acceptedNames(paramsM, "versions"), nil
}

func (s *mqlTls) ciphers(params any) ([]any, error) {
	paramsM, ok := params.(map[string]any)
	// only happens in case of unexpected errors or null
	if !ok {
		s.Ciphers.State = plugin.StateIsSet | plugin.StateIsNull
		return []any{}, nil
	}

	return acceptedNames(paramsM, "ciphers"), nil
}

func (s *mqlTls) cipherSuites(params any) ([]any, error) {
	paramsM, ok := params.(map[string]any)
	if !ok {
		s.CipherSuites.State = plugin.StateIsSet | plugin.StateIsNull
		return []any{}, nil
	}

	raw, ok := paramsM["ciphers"]
	if !ok {
		return []any{}, nil
	}

	data := raw.(map[string]any)
	names := make([]string, 0, len(data))
	for name, supported := range data {
		if b, _ := supported.(bool); b {
			names = append(names, name)
		}
	}
	sort.Strings(names) // map iteration is non-deterministic; keep a stable order

	res := make([]any, 0, len(names))
	for _, name := range names {
		info := classifyCipher(name)
		resource, err := CreateResource(s.MqlRuntime, "tls.cipher", map[string]*llx.RawData{
			"__id":           llx.StringData("tls.cipher/" + name),
			"name":           llx.StringData(name),
			"keyExchange":    llx.StringData(info.keyExchange),
			"authentication": llx.StringData(info.authentication),
			"encryption":     llx.StringData(info.encryption),
			"mac":            llx.StringData(info.mac),
			"forwardSecrecy": llx.BoolData(info.forwardSecrecy),
			"aead":           llx.BoolData(info.aead),
			"export":         llx.BoolData(info.export),
			"nullCipher":     llx.BoolData(info.null),
			"anonymous":      llx.BoolData(info.anonymous),
			"cbc":            llx.BoolData(info.cbc),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, resource)
	}

	return res, nil
}

func (s *mqlTls) extensions(params any) ([]any, error) {
	paramsM, ok := params.(map[string]any)
	// only happens in case of unexpected errors or null
	if !ok {
		s.Extensions.State = plugin.StateIsSet | plugin.StateIsNull
		return []any{}, nil
	}

	return acceptedNames(paramsM, "extensions"), nil
}

// gatherTlsCertificates returns the certificates the server presents with SNI
// and, separately, those it presents without SNI that differ from them. A
// failed handshake without SNI does not affect the SNI certificates: it is
// returned as nonSniErr, and a server that refuses such clients with a TLS
// alert, as Cloudflare does, presents no certificate to them at all, so that
// case yields no non-SNI certificates and no error.
func gatherTlsCertificates(proto, host, port, domainName string, upgrade func(net.Conn) error) (sniCerts, nonSniCerts []*x509.Certificate, nonSniErr, err error) {
	isSNIcert := map[string]struct{}{}
	addr := net.JoinHostPort(host, port)
	log.Trace().
		Str("address", addr).
		Str("domain_name", domainName).
		Dur("timeout", DefaultDialerTimeout).
		Msg("network.tls> gathering tls certificates")
	conn, err := dialTLSClient(proto, addr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         sniName(domainName, host),
	}, upgrade)
	if err != nil {
		return nil, nil, nil, err
	}
	defer conn.Close()

	// Get the ConnectionState where we can find x509.Certificate(s)
	sniCerts = conn.ConnectionState().PeerCertificates
	for _, sniCert := range sniCerts {
		isSNIcert[string(sniCert.Raw)] = struct{}{}
	}

	nonSniCerts = []*x509.Certificate{}
	potentialNonSniCerts, err := nonSniPeerCertificates(proto, addr, upgrade)
	if err != nil {
		// crypto/tls reports an alert the server sent as a "remote error".
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "remote error" {
			return sniCerts, nonSniCerts, nil, nil
		}
		return sniCerts, nil, err, nil
	}
	for _, nonSniCert := range potentialNonSniCerts {
		if _, ok := isSNIcert[string(nonSniCert.Raw)]; !ok {
			nonSniCerts = append(nonSniCerts, nonSniCert)
		}
	}

	return sniCerts, nonSniCerts, nil, nil
}

// nonSniPeerCertificates returns the certificates the server presents to a
// client that sends no SNI: an empty ServerName leaves the extension out.
func nonSniPeerCertificates(proto, addr string, upgrade func(net.Conn) error) ([]*x509.Certificate, error) {
	conn, err := dialTLSClient(proto, addr, &tls.Config{InsecureSkipVerify: true}, upgrade)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates, nil
}

// sniName is the server name Go's TLS client sends: the domain name under
// test, else the dialed host, as tls.Dial derives it from the address. An IP
// address there sends no SNI.
func sniName(domainName, host string) string {
	if domainName != "" {
		return domainName
	}
	return host
}

// dialTCP connects to addr, runs upgrade when it is set, and leaves the
// connection with DefaultDialerTimeout to complete the handshake that follows.
// upgrade is the exchange an application protocol needs before TLS, such as
// SMTP's EHLO and STARTTLS; nil for a port that speaks TLS from the first byte.
func dialTCP(proto, addr string, upgrade func(net.Conn) error) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: DefaultDialerTimeout}).Dial(proto, addr)
	if err != nil {
		return nil, err
	}
	if upgrade != nil {
		if err := conn.SetDeadline(time.Now().Add(tlsshake.StartTLSTimeout)); err != nil {
			conn.Close()
			return nil, err
		}
		if err := upgrade(conn); err != nil {
			conn.Close()
			return nil, err
		}
	}
	if err := conn.SetDeadline(time.Now().Add(DefaultDialerTimeout)); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// dialTLSClient completes Go's TLS client handshake over dialTCP. The deadline
// dialTCP set covers the handshake, as the dialer's timeout does in tls.Dial.
//
// The handshake offers every version and suite Go implements, so a legacy
// server's certificate and connection state can still be read and judged. Go
// leaves RSA key exchange and 3DES out of a client's defaults, and since Go 1.27
// no GODEBUG puts them back: they are offered only when the config lists them.
// The server still picks what is negotiated, TLS 1.3 ignores the suite list, and
// nothing secret is sent over these connections.
func dialTLSClient(proto, addr string, conf *tls.Config, upgrade func(net.Conn) error) (*tls.Conn, error) {
	raw, err := dialTCP(proto, addr, upgrade)
	if err != nil {
		return nil, err
	}
	conf = conf.Clone()
	conf.MinVersion = tls.VersionTLS10                  // nosemgrep: go-insecure-tls
	conf.CipherSuites = connection.LegacyCipherSuites() // nosemgrep: go-insecure-tls
	conn := tls.Client(raw, conf)
	if err := conn.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// upgrade is the exchange that precedes every handshake on this connection,
// nil when the endpoint speaks TLS from the first byte.
func (s *mqlTls) upgrade() (func(net.Conn) error, error) {
	return starttls.UpgradeWith(s.StartTls.Data, starttls.Options{ServerName: s.upgradeServerName()})
}

// upgradeServerName is the name an upgrade addresses the server by, which
// XMPP needs for its stream header: the domain name under test, else the
// host the socket names when that is not an IP address. Empty leaves the
// choice to the upgrade.
func (s *mqlTls) upgradeServerName() string {
	if s.DomainName.Data != "" {
		return s.DomainName.Data
	}
	if s.Socket.Data == nil {
		return ""
	}
	if host := s.Socket.Data.Address.Data; net.ParseIP(host) == nil {
		return host
	}
	return ""
}

// explainRefusedHandshake adds the likely cause to a handshake_failure alert
// a server sent Go's TLS client after it completed TLS 1.3 handshakes with the
// probes. Both offer the same TLS 1.3 cipher suites, groups and signature
// schemes. The difference is signature_algorithms_cert: Go's TLS client sends
// it without ML-DSA, the probes do not send it, and a server whose certificate
// chain is signed with ML-DSA then has no chain it may present to Go's client.
// Any other error is returned unchanged.
func explainRefusedHandshake(err error, tls13 bool) error {
	if err == nil || !tls13 {
		return err
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "remote error" || opErr.Err == nil || opErr.Err.Error() != "tls: handshake failure" {
		return err
	}
	return errors.Wrap(err, "the server completed TLS 1.3 handshakes with the probes but refused Go's TLS client,"+
		" most likely because its certificate chain is signed with ML-DSA, which Go's TLS client does not offer for certificate signatures;"+
		" its certificates and negotiated parameters cannot be read")
}

// tls13Probed reports whether the handshake probes completed a TLS 1.3
// handshake. Callers hold s.lock.
func (s *mqlTls) tls13Probed() bool {
	return s.tester != nil && s.tester.Findings.Versions["tls1.3"]
}

func (s *mqlTls) supportedGroups(params any) ([]any, error) {
	paramsM, ok := params.(map[string]any)
	// only happens in case of unexpected errors or null
	if !ok {
		s.SupportedGroups.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return acceptedGroups(paramsM), nil
}

func (s *mqlTls) tls12SupportedGroups(params any) ([]any, error) {
	paramsM, ok := params.(map[string]any)
	// only happens in case of unexpected errors or null
	if !ok {
		s.Tls12SupportedGroups.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return acceptedNames(paramsM, "tls12Groups"), nil
}

func (s *mqlTls) supportedSignatureSchemes(params any) ([]any, error) {
	paramsM, ok := params.(map[string]any)
	// only happens in case of unexpected errors or null
	if !ok {
		s.SupportedSignatureSchemes.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return acceptedNames(paramsM, "signatureSchemes"), nil
}

func (s *mqlTls) dhParameterBits(params any) (int64, error) {
	bits, ok := tlsParam[int64](params, "dhParameterBits")
	if !ok {
		s.DhParameterBits.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return bits, nil
}

func (s *mqlTls) tls12SignatureScheme(params any) (string, error) {
	scheme, ok := tlsParam[string](params, "tls12SignatureScheme")
	if !ok {
		s.Tls12SignatureScheme.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return scheme, nil
}

// tlsParam reads a scalar from the params dict; false when it is absent.
func tlsParam[T any](params any, key string) (T, bool) {
	var zero T
	paramsM, ok := params.(map[string]any)
	if !ok {
		return zero, false
	}
	v, ok := paramsM[key].(T)
	if !ok {
		return zero, false
	}
	return v, true
}

// acceptedGroups lists, sorted by name, the key exchange groups the params
// record as accepted.
func acceptedGroups(params map[string]any) []any {
	return acceptedNames(params, "groups")
}

// acceptedNames lists, sorted, the names the params map under key records as
// accepted.
func acceptedNames(params map[string]any, key string) []any {
	data, _ := params[key].(map[string]any)
	names := make([]string, 0, len(data))
	for name, accepted := range data {
		if b, ok := accepted.(bool); ok && b {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	res := make([]any, len(names))
	for i := range names {
		res[i] = names[i]
	}
	return res
}

// we should only detect once if the socket is running on TLS or not, if we have already detected it and, it
// is NOT a TLS connection, we should exit fast.
//
// NOTE that this method should be called by functions once they have locked the Mutex inside `mqlTlsInternal`
func (s *mqlTls) unsafeTLSTest(socket *mqlSocket, domainName string) error {
	if s.tlsEnabled != nil {
		return s.Error
	}

	host := socket.Address.Data
	port := socket.Port.Data
	proto := socket.Protocol.Data

	upgrade, err := s.upgrade()
	if err != nil {
		s.tlsEnabled = new(false)
		s.Error = err
		return err
	}
	s.tester = tlsshake.New(proto, domainName, host, int(port))
	s.tester.StartTLS = upgrade
	if err := s.tester.Test(tlsshake.DefaultScanConfig()); err != nil {

		log.Debug().
			Str("host", host).
			Str("proto", proto).
			Int64("port", port).
			Interface("findings", s.tester.Findings).
			Bool("tls_enabled", false).
			Msg("network.tls> detection")
		s.tlsEnabled = new(false)

		if errors.Is(err, tlsshake.ErrFailedToConnect) ||
			errors.Is(err, tlsshake.ErrFailedToWrite) ||
			errors.Is(err, tlsshake.ErrTimeout) ||
			errors.Is(err, tlsshake.ErrFailedToTlsResponse) {

			s.Params.State = plugin.StateIsSet | plugin.StateIsNull
			s.Certificates.State = plugin.StateIsSet | plugin.StateIsNull
			s.NonSniCertificates.State = plugin.StateIsSet | plugin.StateIsNull
			s.NegotiatedGroup.State = plugin.StateIsSet | plugin.StateIsNull
			s.NegotiatedVersion.State = plugin.StateIsSet | plugin.StateIsNull
			s.NegotiatedCipher.State = plugin.StateIsSet | plugin.StateIsNull
			return nil
		}

		s.Error = err
		return s.Error
	}

	s.tlsEnabled = new(len(s.tester.Findings.Versions) != 0)

	log.Debug().
		Str("host", host).
		Str("proto", proto).
		Int64("port", port).
		Strs("versions", s.tester.Findings.Errors).
		Interface("versions", s.tester.Findings.Versions).
		Bool("tls_enabled", *s.tlsEnabled).
		Msg("network.tls> detection")
	return nil
}

// TLSEnabled checks if the provider socket speaks TLS or plain text (like HTTP)
func (s *mqlTls) TLSEnabled(socket *mqlSocket, domainName string) (enabled bool, err error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.tlsEnabled == nil {
		// we only detect once
		err = s.unsafeTLSTest(socket, domainName)
	} else {
		err = s.Error
	}

	enabled = *s.tlsEnabled

	return
}

// certificatesWithFallback returns the leaf chain to report. It prefers the
// chain the live crypto/tls connection negotiated. When that handshake failed,
// it falls back to the chain the handshake tester already read off the wire
// during detection.
//
// The fallback matters for an endpoint that offers only RSA key exchange or
// 3DES. Go 1.27 removed both from its TLS client, and no GODEBUG restores them,
// so tls.DialWithDialer cannot complete a handshake and gatherTlsCertificates
// returns nothing. The handshake tester speaks the protocol on a raw
// connection and does not depend on crypto/tls negotiating a shared suite, so
// it still receives and parses the server's Certificate message. Surfacing that
// chain lets such legacy endpoints report certificate posture instead of
// leaving every certificate check unevaluated. The live chain is still
// preferred whenever it is available, because it is the chain the reported
// connection parameters describe.
func certificatesWithFallback(dialed []*x509.Certificate, dialErr error, tester *tlsshake.Tester) ([]*x509.Certificate, error) {
	if dialErr == nil {
		return dialed, nil
	}
	if tester != nil {
		if certs := tester.Findings.Certificates; len(certs) != 0 {
			return certs, nil
		}
		if certs := tester.Findings.NonSNIcertificates; len(certs) != 0 {
			return certs, nil
		}
	}
	return nil, dialErr
}

// readTLS13Handshake connects to the server as a TLS 1.3 client that accepts
// ML-DSA certificates and returns what the server presents to it.
func readTLS13Handshake(proto, host, port, domainName string, upgrade func(net.Conn) error) (*tlsshake.Handshake13, error) {
	conn, err := dialTCP(proto, net.JoinHostPort(host, port), upgrade)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return tlsshake.ReadHandshake13(conn, domainName)
}

// tls13Handshake returns the result of readTLS13Handshake and connects only
// once per resource. Callers hold s.lock.
func (s *mqlTls) tls13Handshake(proto, host, port, domainName string) (*tlsshake.Handshake13, error) {
	if !s.handshake13Done {
		upgrade, err := s.upgrade()
		if err != nil {
			return nil, err
		}
		s.handshake13, s.handshake13Err = readTLS13Handshake(proto, host, port, domainName, upgrade)
		s.handshake13Done = true
	}
	return s.handshake13, s.handshake13Err
}

// preferMLDSAChain decides between the chain Go's TLS client received and the
// one the server presents to a client that accepts ML-DSA certificates.
//
// Go 1.27 does not accept certificate chains signed with ML-DSA. A server that
// only has such a chain refuses Go's client, and a server that also has a
// classical certificate presents that one to it. The ML-DSA chain is what a
// post-quantum client gets and what post-quantum readiness depends on, so it
// is reported whenever the server has one. It also stands in when Go's client
// was refused. In every other case Go's result is kept unchanged.
func preferMLDSAChain(hs *tlsshake.Handshake13, certs, nonSniCerts []*x509.Certificate, nonSniErr, err error) ([]*x509.Certificate, []*x509.Certificate, error, error) {
	if hs == nil || len(hs.Certificates) == 0 {
		return certs, nonSniCerts, nonSniErr, err
	}
	if err != nil {
		return hs.Certificates, []*x509.Certificate{}, nil, nil
	}
	if hs.Certificates[0].PublicKeyAlgorithm == x509.MLDSA {
		return hs.Certificates, nonSniCerts, nonSniErr, nil
	}
	return certs, nonSniCerts, nonSniErr, err
}

func (s *mqlTls) populateCertificates(socket *mqlSocket, domainName string) error {
	enabled, err := s.TLSEnabled(socket, domainName)
	if err != nil {
		return err
	}

	if !enabled {
		return nil
	}

	s.lock.Lock()
	defer s.lock.Unlock()

	host := socket.Address.Data
	port := socket.Port.Data
	proto := socket.Protocol.Data

	upgrade, err := s.upgrade()
	if err != nil {
		return err
	}
	certs, nonSniCerts, nonSniErr, err := gatherTlsCertificates(proto, host, strconv.FormatInt(port, 10), domainName, upgrade)
	if s.tls13Probed() {
		if hs, hsErr := s.tls13Handshake(proto, host, strconv.FormatInt(port, 10), domainName); hsErr == nil {
			certs, nonSniCerts, nonSniErr, err = preferMLDSAChain(hs, certs, nonSniCerts, nonSniErr, err)
		} else {
			log.Debug().Err(hsErr).Msg("network.tls> could not read the certificates as a client that accepts ML-DSA")
		}
	}
	certs, err = certificatesWithFallback(certs, err, s.tester)
	if err != nil {
		err = explainRefusedHandshake(err, s.tls13Probed())
		s.Certificates = plugin.TValue[[]any]{Error: err, State: plugin.StateIsSet}
		s.NonSniCertificates = plugin.TValue[[]any]{Error: err, State: plugin.StateIsSet}
		return err
	}

	// The handshake tester checks revocation and records the outcome keyed by
	// string(cert.Signature); reuse that so certificate.isRevoked/revokedAt
	// reflect a real check instead of a hardcoded "not revoked".
	//
	// Its findings describe the chain its own probes negotiated, which is not
	// always this one. A host that serves both an RSA and an ECDSA certificate
	// hands the tester's TLS 1.2 probe one leaf and this TLS 1.3 connection
	// another, and the tester's answer is then about a certificate nobody is
	// reporting on. Fill in whatever is missing against the chain actually being
	// reported. Default to an empty (non-nil) map so parseCertificates never
	// receives nil.
	revocations := map[string]*tlsshake.Revocation{}
	if s.tester != nil && s.tester.Findings.Revocations != nil {
		revocations = s.tester.Findings.Revocations
	}
	revocations = withChainRevocations(revocations, certs)

	mqlCerts, _, err := parseCertificates(s.MqlRuntime, certs, revocations)
	if err != nil {
		s.Certificates = plugin.TValue[[]any]{Error: err, State: plugin.StateIsSet}
	} else {
		s.Certificates = plugin.TValue[[]any]{Data: mqlCerts, State: plugin.StateIsSet}
	}

	if nonSniErr != nil {
		s.NonSniCertificates = plugin.TValue[[]any]{Error: nonSniErr, State: plugin.StateIsSet}
		return nil
	}
	mqlNonSniCerts, _, err := parseCertificates(s.MqlRuntime, nonSniCerts, revocations)
	if err != nil {
		s.NonSniCertificates = plugin.TValue[[]any]{Error: err, State: plugin.StateIsSet}
	} else {
		s.NonSniCertificates = plugin.TValue[[]any]{Data: mqlNonSniCerts, State: plugin.StateIsSet}
	}
	return nil
}

func (s *mqlTls) certificates(socket *mqlSocket, domainName string) ([]any, error) {
	return nil, s.populateCertificates(socket, domainName)
}

func (s *mqlTls) nonSniCertificates(socket *mqlSocket, domainName string) ([]any, error) {
	return nil, s.populateCertificates(socket, domainName)
}

// certificateMatchesDomain reports whether the served leaf certificate covers
// the connection's domain name, applying RFC 6125 SAN matching (including
// wildcards). It isolates hostname coverage from chain trust and expiry. When
// there is no domain name to match (e.g. connecting directly to an IP), the
// field is null.
func (s *mqlTls) certificateMatchesDomain() (bool, error) {
	domainName := s.GetDomainName()
	if domainName.Error != nil {
		return false, domainName.Error
	}
	if domainName.Data == "" {
		s.CertificateMatchesDomain.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}

	certs := s.GetCertificates()
	if certs.Error != nil {
		return false, certs.Error
	}
	if len(certs.Data) == 0 {
		s.CertificateMatchesDomain.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}

	leaf, ok := certs.Data[0].(*mqlCertificate)
	if !ok || leaf.cert.Data == nil {
		s.CertificateMatchesDomain.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}

	return certMatchesDomain(leaf.cert.Data, domainName.Data), nil
}

// chainVerified reports whether the served chain leads from the leaf to a
// trusted root (roots, or the system pool when nil). It is chain trust only:
// whether the leaf covers the host is tls.certificateMatchesDomain. Verifying
// with the host name as well made a certificate served for another name read
// as an untrusted chain, so one problem failed both checks.
func chainVerified(certificateList []*x509.Certificate, roots *x509.CertPool) bool {
	if len(certificateList) == 0 {
		return false
	}
	intermediates := x509.NewCertPool()
	for i := 1; i < len(certificateList); i++ {
		intermediates.AddCert(certificateList[i])
	}
	chains, err := certificateList[0].Verify(x509.VerifyOptions{
		Intermediates: intermediates,
		Roots:         roots,
	})
	return err == nil && len(chains) != 0 && chains[0][0].Equal(certificateList[0])
}

// certMatchesDomain reports whether the certificate is valid for the given
// domain name. It applies RFC 6125 matching against the certificate's Subject
// Alternative Name DNS entries, including wildcards (`*.example.com` covers
// `api.example.com`). Following modern client behavior, the Subject Common
// Name is not consulted.
func certMatchesDomain(cert *x509.Certificate, domainName string) bool {
	return cert.VerifyHostname(domainName) == nil
}

// getConnectionState performs a single Go stdlib TLS connection and caches the result.
// All three negotiated* fields share this connection — only one dial is made.
func (s *mqlTls) getConnectionState(socket *mqlSocket, domainName string) (*tls.ConnectionState, error) {
	s.lock.Lock()
	if s.connStateDone {
		cs, err := s.connState, s.connStateErr
		s.lock.Unlock()
		return cs, err
	}
	s.lock.Unlock()

	host := socket.Address.Data
	port := socket.Port.Data
	proto := socket.Protocol.Data
	addr := net.JoinHostPort(host, strconv.FormatInt(port, 10))

	upgrade, err := s.upgrade()
	if err != nil {
		return nil, err
	}
	conn, err := dialTLSClient(proto, addr,
		&tls.Config{InsecureSkipVerify: true, ServerName: sniName(domainName, host)},
		upgrade,
	)

	s.lock.Lock()
	defer s.lock.Unlock()
	if s.connStateDone {
		// Another goroutine won the race — close our redundant connection
		if conn != nil {
			conn.Close()
		}
		return s.connState, s.connStateErr
	}
	s.connStateDone = true
	if err != nil && s.tls13Probed() {
		// Go's TLS client is refused by a server whose only certificate chain
		// is signed with ML-DSA. The client that accepts such chains reads the
		// same parameters.
		if hs, hsErr := s.tls13Handshake(proto, host, strconv.FormatInt(port, 10), domainName); hsErr == nil {
			s.connState = &tls.ConnectionState{
				Version:          tls.VersionTLS13,
				CipherSuite:      hs.CipherSuite,
				CurveID:          tls.CurveID(hs.Group),
				PeerCertificates: hs.Certificates,
			}
			return s.connState, nil
		}
	}
	if err != nil {
		s.connStateErr = explainRefusedHandshake(err, s.tls13Probed())
		return nil, s.connStateErr
	}
	cs := conn.ConnectionState()
	conn.Close()
	s.connState = &cs
	return s.connState, nil
}

func (s *mqlTls) negotiatedGroup(socket *mqlSocket, domainName string) (string, error) {
	enabled, err := s.TLSEnabled(socket, domainName)
	if err != nil {
		return "", err
	}
	if !enabled {
		s.NegotiatedGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	cs, err := s.getConnectionState(socket, domainName)
	if err != nil {
		return "", err
	}
	if cs.CurveID == 0 {
		s.NegotiatedGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return cs.CurveID.String(), nil
}

func (s *mqlTls) negotiatedVersion(socket *mqlSocket, domainName string) (string, error) {
	enabled, err := s.TLSEnabled(socket, domainName)
	if err != nil {
		return "", err
	}
	if !enabled {
		s.NegotiatedVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	cs, err := s.getConnectionState(socket, domainName)
	if err != nil {
		return "", err
	}
	return tls.VersionName(cs.Version), nil
}

func (s *mqlTls) negotiatedCipher(socket *mqlSocket, domainName string) (string, error) {
	enabled, err := s.TLSEnabled(socket, domainName)
	if err != nil {
		return "", err
	}
	if !enabled {
		s.NegotiatedCipher.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	cs, err := s.getConnectionState(socket, domainName)
	if err != nil {
		return "", err
	}
	return tls.CipherSuiteName(cs.CipherSuite), nil
}
