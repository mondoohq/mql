// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/pem"
	"errors"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/activedirectory/connection"
)

func (a *mqlActivedirectory) ldapTlsSession() (connection.TLSSession, bool) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	return conn.LDAPTLSSession()
}

func (a *mqlActivedirectory) ldapTlsVersion() (string, error) {
	session, ok := a.ldapTlsSession()
	if !ok {
		a.LdapTlsVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.Version, nil
}

func (a *mqlActivedirectory) ldapTlsCipherSuite() (string, error) {
	session, ok := a.ldapTlsSession()
	if !ok {
		a.LdapTlsCipherSuite.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.CipherSuite, nil
}

func (a *mqlActivedirectory) ldapTlsKeyExchangeGroup() (string, error) {
	session, ok := a.ldapTlsSession()
	if !ok || session.KeyExchangeGroup == "" {
		a.LdapTlsKeyExchangeGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.KeyExchangeGroup, nil
}

func (a *mqlActivedirectory) ldapTlsCertificate() (plugin.Resource, error) {
	session, ok := a.ldapTlsSession()
	if !ok || len(session.Certificates) == 0 {
		a.LdapTlsCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	var b strings.Builder
	if err := pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: session.Certificates[0].Raw}); err != nil {
		return nil, err
	}
	certs, err := a.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(b.String()),
	})
	if err != nil {
		return nil, err
	}
	list, err := a.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok || len(items) == 0 {
		a.LdapTlsCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cert, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return cert, nil
}
