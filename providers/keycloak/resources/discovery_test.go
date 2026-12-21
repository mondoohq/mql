// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/keycloak/connection"
)

func TestScopedConfigCarriesTheCertificateAuthority(t *testing.T) {
	// Synthetic: a root connection to a server published under a private
	// authority, as passed with --ca-cert.
	conf := &inventory.Config{
		Type: "keycloak",
		Options: map[string]string{
			"url":                   "https://keycloak.example.com",
			"username":              "admin",
			connection.OptionCACert: "/etc/ssl/keycloak-ca.pem",
		},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("admin", "pw")},
	}
	conn, err := connection.NewKeycloakConnection(1, &inventory.Asset{}, &inventory.Config{
		Type:        "keycloak",
		Options:     map[string]string{"url": "https://keycloak.example.com", "username": "admin"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("admin", "pw")},
	})
	require.NoError(t, err)

	child := scopedConfig(conn, conf, "production")
	assert.Equal(t, "/etc/ssl/keycloak-ca.pem", child.Options[connection.OptionCACert])
	assert.Equal(t, "production", child.Options["realmName"])
	assert.Equal(t, "https://keycloak.example.com", child.Options["url"])
}
