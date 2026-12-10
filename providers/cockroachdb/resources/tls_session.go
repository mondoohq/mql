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
	"go.mondoo.com/mql/providers/cockroachdb/connection"
)

func (r *mqlCockroachdbCluster) tlsSession() (connection.TLSSession, bool, error) {
	return crdbConnection(r.MqlRuntime).TLSSession()
}

func (r *mqlCockroachdbCluster) serverCertificates() ([]any, error) {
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
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return items, nil
}

// tlsString returns one value of the TLS session, null when the connection is
// not encrypted or the session has no such value.
func (r *mqlCockroachdbCluster) tlsString(field *plugin.TValue[string], value func(connection.TLSSession) string) (string, error) {
	session, ok, err := r.tlsSession()
	if err != nil {
		return "", err
	}
	if !ok || value(session) == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return value(session), nil
}

func (r *mqlCockroachdbCluster) negotiatedTlsVersion() (string, error) {
	return r.tlsString(&r.NegotiatedTlsVersion, func(s connection.TLSSession) string { return s.Version })
}

func (r *mqlCockroachdbCluster) negotiatedCipherSuite() (string, error) {
	return r.tlsString(&r.NegotiatedCipherSuite, func(s connection.TLSSession) string { return s.CipherSuite })
}

func (r *mqlCockroachdbCluster) negotiatedKeyExchangeGroup() (string, error) {
	return r.tlsString(&r.NegotiatedKeyExchangeGroup, func(s connection.TLSSession) string { return s.KeyExchangeGroup })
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
