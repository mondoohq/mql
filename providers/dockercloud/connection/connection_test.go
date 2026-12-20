// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestNewConnectionCredentials(t *testing.T) {
	t.Setenv("DOCKERHUB_USERNAME", "")
	t.Setenv("DOCKERHUB_TOKEN", "")
	asset := &inventory.Asset{}

	conf := &inventory.Config{
		Options:     map[string]string{OptionOrganization: "docker"},
		Credentials: []*vault.Credential{testCredential()},
	}
	c, err := NewDockercloudConnection(1, asset, conf)
	require.NoError(t, err)
	assert.Equal(t, "moby", c.Username())
	assert.Equal(t, "docker", c.Organization())
	assert.Equal(t, "docker", c.Namespace())

	conf = &inventory.Config{
		Credentials: []*vault.Credential{testCredential()},
	}
	c, err = NewDockercloudConnection(1, asset, conf)
	require.NoError(t, err)
	assert.Equal(t, "", c.Organization())
	assert.Equal(t, "moby", c.Namespace(), "without an organization the scan covers the account namespace")

	_, err = NewDockercloudConnection(1, asset, &inventory.Config{})
	require.Error(t, err)

	t.Setenv("DOCKERHUB_USERNAME", "envuser")
	t.Setenv("DOCKERHUB_TOKEN", "envtoken")
	c, err = NewDockercloudConnection(1, asset, &inventory.Config{})
	require.NoError(t, err)
	assert.Equal(t, "envuser", c.Username())
}

func TestErrorMessageMixedTypes(t *testing.T) {
	// Synthetic: from the audit log 429 body in https://docs.docker.com/reference/api/hub/latest/#tag/audit-logs/operation/AuditLogs_ListAuditLogs
	assert.Equal(t, "Rate limit exceeded", errorMessage([]byte(`{"detail":"Rate limit exceeded","error":false}`)))
}

// testCredential is a fake username and access token, used only against a
// local test server.
func testCredential() *vault.Credential {
	return &vault.Credential{
		Type:   vault.CredentialType_password,
		User:   testUser,
		Secret: []byte(strings.Repeat("x", 8)),
	}
}

const testUser = "moby"
