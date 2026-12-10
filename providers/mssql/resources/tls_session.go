// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mssql/connection"
)

type mqlMssqlServerInternal struct {
	tlsOnce  sync.Once
	tlsState connection.TLSSession
	tlsOk    bool
	tlsErr   error
}

// tlsSession returns the TLS session of the scan's connection. A query runs
// first so the pool has dialed, and so the handshake has happened, at least
// once. The result is read once and shared by every TLS field.
func (c *mqlMssqlServer) tlsSession() (connection.TLSSession, bool, error) {
	c.tlsOnce.Do(func() {
		conn := mssqlConnection(c.MqlRuntime)
		client, err := conn.Client()
		if err != nil {
			c.tlsErr = err
			return
		}
		if err := client.PingContext(mssqlContext()); err != nil {
			c.tlsErr = err
			return
		}
		c.tlsState, c.tlsOk = conn.TLSSession()
	})
	return c.tlsState, c.tlsOk, c.tlsErr
}

func (c *mqlMssqlServer) serverCertificates() ([]any, error) {
	session, ok, err := c.tlsSession()
	if err != nil {
		return nil, err
	}
	if !ok || len(session.Certificates) == 0 {
		c.ServerCertificates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	certs, err := c.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(certificatesPEM(session.Certificates)),
	})
	if err != nil {
		return nil, err
	}
	list, err := c.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, _ := list.Value.([]any)
	return items, nil
}

func (c *mqlMssqlServer) negotiatedTlsVersion() (string, error) {
	session, ok, err := c.tlsSession()
	if err != nil {
		return "", err
	}
	if !ok {
		c.NegotiatedTlsVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.Version, nil
}

func (c *mqlMssqlServer) negotiatedCipherSuite() (string, error) {
	session, ok, err := c.tlsSession()
	if err != nil {
		return "", err
	}
	if !ok {
		c.NegotiatedCipherSuite.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.CipherSuite, nil
}

func (c *mqlMssqlServer) negotiatedKeyExchangeGroup() (string, error) {
	session, ok, err := c.tlsSession()
	if err != nil {
		return "", err
	}
	if !ok || session.KeyExchangeGroup == "" {
		c.NegotiatedKeyExchangeGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.KeyExchangeGroup, nil
}

// isConnectionEncrypted reads the scan session's own row of
// sys.dm_exec_connections. A session always sees its own connection, so no
// VIEW SERVER STATE is required.
func (c *mqlMssqlServer) isConnectionEncrypted() (bool, error) {
	client, err := mssqlClient(c.MqlRuntime)
	if err != nil {
		return false, err
	}
	const q = `SELECT encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID`
	var v sql.NullString
	if err := client.QueryRowContext(mssqlContext(), q).Scan(&v); err != nil {
		return false, err
	}
	encrypted, ok := parseEncryptOption(v)
	if !ok {
		c.IsConnectionEncrypted.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return encrypted, nil
}

// parseEncryptOption reads sys.dm_exec_connections.encrypt_option, which
// SQL Server reports as the text TRUE or FALSE. Anything else is unknown.
func parseEncryptOption(v sql.NullString) (bool, bool) {
	if !v.Valid {
		return false, false
	}
	switch strings.ToUpper(strings.TrimSpace(v.String)) {
	case "TRUE":
		return true, true
	case "FALSE":
		return false, true
	default:
		return false, false
	}
}

func (c *mqlMssqlServer) forceStrictEncryption() (bool, error) {
	v, ok := c.regReadInt(superSocketNetLib, "ForceStrictEncryption")
	if !ok {
		c.ForceStrictEncryption.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return v == 1, nil
}

func (c *mqlMssqlServer) certificateThumbprint() (string, error) {
	v, ok := c.regReadString(superSocketNetLib, "Certificate")
	thumbprint := normalizeThumbprint(v)
	if !ok || thumbprint == "" {
		c.CertificateThumbprint.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return thumbprint, nil
}

// normalizeThumbprint upper-cases a certificate thumbprint and drops the
// spaces and colons some tools write between the hex pairs, so it compares
// equal to the thumbprint Windows shows for the certificate.
func normalizeThumbprint(v string) string {
	v = strings.NewReplacer(" ", "", ":", "", "\u200e", "").Replace(strings.TrimSpace(v))
	return strings.ToUpper(v)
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
