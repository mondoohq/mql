// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: the forms of address a user can give.
func TestAPIRoot(t *testing.T) {
	cases := []struct {
		target string
		root   string
		host   string
	}{
		{"https://ca.example.com:8443", "https://ca.example.com:8443/ejbca/ejbca-rest-api", "ca.example.com:8443"},
		{"ca.example.com:8443", "https://ca.example.com:8443/ejbca/ejbca-rest-api", "ca.example.com:8443"},
		{"ca.example.com", "https://ca.example.com/ejbca/ejbca-rest-api", "ca.example.com"},
		{"https://ca.example.com/", "https://ca.example.com/ejbca/ejbca-rest-api", "ca.example.com"},
		{"https://ca.example.com/ejbca", "https://ca.example.com/ejbca/ejbca-rest-api", "ca.example.com"},
		{"https://ca.example.com/ejbca/ejbca-rest-api/", "https://ca.example.com/ejbca/ejbca-rest-api", "ca.example.com"},
		{"https://proxy.example.com/pki", "https://proxy.example.com/pki/ejbca/ejbca-rest-api", "proxy.example.com"},
	}
	for _, c := range cases {
		root, host, err := APIRoot(c.target)
		require.NoError(t, err, c.target)
		assert.Equal(t, c.root, root, c.target)
		assert.Equal(t, c.host, host, c.target)
	}
}

// Synthetic: addresses that cannot carry a client certificate login.
func TestAPIRootRejects(t *testing.T) {
	for _, target := range []string{"", "  ", "http://ca.example.com:8080", "ldap://ca.example.com", "https://"} {
		_, _, err := APIRoot(target)
		assert.Error(t, err, target)
	}
}

// Synthetic: a connection without both halves of the login.
func TestConnectionNeedsCertificateAndKey(t *testing.T) {
	_, err := NewEjbcaConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{OptionURL: "https://ca.example.com"},
	})
	assert.ErrorContains(t, err, "a client certificate and its key are required")

	_, err = NewEjbcaConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{OptionURL: "https://ca.example.com"},
		Credentials: []*vault.Credential{vault.NewPrivateKeyCredential("", []byte("not a key"), "")},
	})
	assert.ErrorContains(t, err, "a client certificate and its key are required")

	_, err = NewEjbcaConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{OptionURL: "https://ca.example.com", OptionClientCertificate: "not a certificate"},
		Credentials: []*vault.Credential{vault.NewPrivateKeyCredential("", []byte("not a key"), "")},
	})
	assert.ErrorContains(t, err, "cannot be used")
}
