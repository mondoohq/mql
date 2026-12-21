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

// A token, which may come from the bk CLI login on this host, is only ever
// sent to the Buildkite API hosts, whatever the inventory carries.
func TestNewBuildkiteConnectionUsesBuildkiteHosts(t *testing.T) {
	apiToken := "api-token"
	conf := &inventory.Config{
		Options: map[string]string{
			OptionOrganization: "acme",
			"url":              "https://buildkite.example.com/",
			"host":             "buildkite.example.com",
			"graphql-url":      "https://buildkite.example.com/graphql",
		},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", apiToken)},
	}
	c, err := NewBuildkiteConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, DefaultRESTURL, c.rest.BaseURL.String())
	assert.Equal(t, DefaultGraphQLURL, c.graphqlURL)
	assert.Equal(t, "acme", c.Organization())
}

func TestNewBuildkiteConnectionRequiresCredentials(t *testing.T) {
	t.Setenv(EnvAPIToken, "")
	t.Setenv(EnvOrganizationSlug, "")
	t.Setenv(EnvOrganization, "")

	// Synthetic: an inventory with an organization but no token.
	_, err := NewBuildkiteConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{OptionOrganization: "acme"},
	})
	assert.ErrorIs(t, err, ErrTokenRequired)

	// Synthetic: the Terraform provider's organization variable fills in a
	// missing organization option.
	t.Setenv(EnvAPIToken, "env-token")
	t.Setenv(EnvOrganization, "tf-org")
	c, err := NewBuildkiteConnection(1, &inventory.Asset{}, &inventory.Config{})
	require.NoError(t, err)
	assert.Equal(t, "tf-org", c.Organization())
}
