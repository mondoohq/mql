// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/yugabyte/connection"
)

func (r *mqlYugabyteYsql) serverCertificates() ([]any, error) {
	session, ok, err := ybConnection(r.MqlRuntime).YSQLTLSSession()
	if err != nil {
		return nil, err
	}
	return certificateList(r.MqlRuntime, session.Certificates, ok, &r.ServerCertificates)
}

// tlsString returns one value of the YSQL TLS session, null when the
// connection is not encrypted or the session has no such value.
func (r *mqlYugabyteYsql) tlsString(field *plugin.TValue[string], value func(connection.TLSSession) string) (string, error) {
	session, ok, err := ybConnection(r.MqlRuntime).YSQLTLSSession()
	if err != nil {
		return "", err
	}
	if !ok || value(session) == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return value(session), nil
}

func (r *mqlYugabyteYsql) negotiatedTlsVersion() (string, error) {
	return r.tlsString(&r.NegotiatedTlsVersion, func(s connection.TLSSession) string { return s.Version })
}

func (r *mqlYugabyteYsql) negotiatedCipherSuite() (string, error) {
	return r.tlsString(&r.NegotiatedCipherSuite, func(s connection.TLSSession) string { return s.CipherSuite })
}

func (r *mqlYugabyteYsql) negotiatedKeyExchangeGroup() (string, error) {
	return r.tlsString(&r.NegotiatedKeyExchangeGroup, func(s connection.TLSSession) string { return s.KeyExchangeGroup })
}

func (r *mqlYugabyteYcql) serverCertificates() ([]any, error) {
	certs, ok, err := ybConnection(r.MqlRuntime).YCQLCertificates()
	if err != nil {
		return nil, err
	}
	return certificateList(r.MqlRuntime, certs, ok, &r.ServerCertificates)
}

func (r *mqlYugabyteMaster) webserverCertificates() ([]any, error) {
	conn := ybConnection(r.MqlRuntime)
	addr := conn.ServerAddress(r.Uuid.Data, r.Address.Data, conn.MasterEndpoint())
	return webserverCertificates(r.MqlRuntime, addr, &r.WebserverCertificates)
}

func (r *mqlYugabyteTserver) webserverCertificates() ([]any, error) {
	conn := ybConnection(r.MqlRuntime)
	addr := conn.ServerAddress(r.Uuid.Data, r.Address.Data, conn.TserverEndpoint())
	return webserverCertificates(r.MqlRuntime, addr, &r.WebserverCertificates)
}

func webserverCertificates(runtime *plugin.Runtime, addr string, field *plugin.TValue[[]any]) ([]any, error) {
	if addr == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	certs, ok, err := ybConnection(runtime).WebserverCertificates(addr)
	if err != nil {
		return nil, err
	}
	return certificateList(runtime, certs, ok, field)
}

// certificateList parses a chain into network.certificate resources. The
// field is null when the connection is not encrypted.
func certificateList(runtime *plugin.Runtime, chain []*x509.Certificate, ok bool, field *plugin.TValue[[]any]) ([]any, error) {
	bundle := certificatesPEM(chain)
	if !ok || bundle == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(bundle),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, isList := list.Value.([]any)
	if !isList {
		return nil, errors.New("unexpected certificate data type")
	}
	return items, nil
}

// certificatesPEM encodes a certificate chain as a PEM bundle, in order.
func certificatesPEM(certs []*x509.Certificate) string {
	var b strings.Builder
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return b.String()
}
