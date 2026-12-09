// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/atlas-sdk/v20250312029/admin"
)

func decodeUserSecurity(t *testing.T, payload string) *admin.UserSecurity {
	t.Helper()
	var s admin.UserSecurity
	require.NoError(t, json.Unmarshal([]byte(payload), &s))
	return &s
}

func TestUserSecurityCaPEMs(t *testing.T) {
	// Synthetic: shaped like the documented GET /groups/{groupId}/userSecurity
	// response, with a distinct placeholder PEM per authority so a swapped or
	// mistyped key shows; no live project with LDAP or a customer CA was
	// available.
	got := userSecurityCaPEMs(decodeUserSecurity(t, `{
		"customerX509": {"cas": "-----BEGIN CERTIFICATE-----\nX509CA\n-----END CERTIFICATE-----"},
		"ldap": {
			"hostname": "ldap.example.test",
			"port": 636,
			"caCertificate": "-----BEGIN CERTIFICATE-----\nLDAPCA\n-----END CERTIFICATE-----"
		}
	}`))
	assert.True(t, got.cacheHasLdap)
	assert.Equal(t, "-----BEGIN CERTIFICATE-----\nLDAPCA\n-----END CERTIFICATE-----", got.cacheLdapCaPEM)
	assert.Equal(t, "-----BEGIN CERTIFICATE-----\nX509CA\n-----END CERTIFICATE-----", got.cacheX509CasPEM)
}

func TestUserSecurityCaPEMsLdapWithoutCa(t *testing.T) {
	// Synthetic: LDAP configured without a certificate authority, and no
	// customer X.509 block. LDAP is still present, so ldapCaCertificates is an
	// empty list rather than null.
	got := userSecurityCaPEMs(decodeUserSecurity(t, `{
		"ldap": {"hostname": "ldap.example.test", "port": 389}
	}`))
	assert.True(t, got.cacheHasLdap)
	assert.Empty(t, got.cacheLdapCaPEM)
	assert.Empty(t, got.cacheX509CasPEM)
}

func TestUserSecurityCaPEMsWithoutLdap(t *testing.T) {
	// Synthetic: a project with neither block, where ldapCaCertificates stays
	// null like the other LDAP fields.
	got := userSecurityCaPEMs(decodeUserSecurity(t, `{"links": []}`))
	assert.False(t, got.cacheHasLdap)
	assert.Empty(t, got.cacheLdapCaPEM)
	assert.Empty(t, got.cacheX509CasPEM)
}
