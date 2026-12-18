// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"encoding/pem"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mysqldb/connection"
)

// tlsSession returns the TLS session of the scan's connection. The server is
// queried first so the pool has dialed at least once.
func (r *mqlMysqldbInstance) tlsSession() (connection.TLSSession, bool, error) {
	conn := mysqldbConnection(r.MqlRuntime)
	if _, err := conn.ServerID(); err != nil {
		return connection.TLSSession{}, false, err
	}
	session, ok := conn.TLSSession()
	return session, ok, nil
}

func (r *mqlMysqldbInstance) serverCertificates() ([]any, error) {
	session, ok, err := r.tlsSession()
	if err != nil {
		return nil, err
	}
	if !ok || len(session.Certificates) == 0 {
		r.ServerCertificates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	certs, err := r.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(certificatesPEM(session.Certificates)),
	})
	if err != nil {
		return nil, err
	}
	list, err := r.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, _ := list.Value.([]any)
	return items, nil
}

func (r *mqlMysqldbInstance) negotiatedTlsVersion() (string, error) {
	session, ok, err := r.tlsSession()
	if err != nil {
		return "", err
	}
	if !ok {
		r.NegotiatedTlsVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.Version, nil
}

func (r *mqlMysqldbInstance) negotiatedCipherSuite() (string, error) {
	session, ok, err := r.tlsSession()
	if err != nil {
		return "", err
	}
	if !ok {
		r.NegotiatedCipherSuite.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.CipherSuite, nil
}

func (r *mqlMysqldbInstance) negotiatedKeyExchangeGroup() (string, error) {
	session, ok, err := r.tlsSession()
	if err != nil {
		return "", err
	}
	if !ok || session.KeyExchangeGroup == "" {
		r.NegotiatedKeyExchangeGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.KeyExchangeGroup, nil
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
