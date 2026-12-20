// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestGetCredentials(t *testing.T) {
	// Synthetic: credential precedence; no target showed this.
	t.Run("environment only", func(t *testing.T) {
		t.Setenv(SCW_ACCESS_KEY_VAR, "SCWENVACCESSKEY00000")
		t.Setenv(SCW_SECRET_KEY_VAR, "env-secret")
		t.Setenv(SCW_ORGANIZATION_ID_VAR, "org-env")
		t.Setenv(SCW_PROJECT_ID_VAR, "proj-env")
		c := GetCredentials(&inventory.Config{})
		assert.Equal(t, Credentials{AccessKey: "SCWENVACCESSKEY00000", SecretKey: "env-secret", OrganizationID: "org-env", ProjectID: "proj-env"}, c)
	})

	t.Run("flags override environment", func(t *testing.T) {
		t.Setenv(SCW_ACCESS_KEY_VAR, "SCWENVACCESSKEY00000")
		t.Setenv(SCW_SECRET_KEY_VAR, "env-secret")
		t.Setenv(SCW_ORGANIZATION_ID_VAR, "org-env")
		t.Setenv(SCW_PROJECT_ID_VAR, "")
		c := GetCredentials(&inventory.Config{
			Credentials: []*vault.Credential{vault.NewPasswordCredential("SCWFLAGACCESSKEY0000", "flag-secret")},
			Options:     map[string]string{OPTION_ORGANIZATION_ID: "org-flag", OPTION_PROJECT_ID: "proj-flag"},
		})
		assert.Equal(t, Credentials{AccessKey: "SCWFLAGACCESSKEY0000", SecretKey: "flag-secret", OrganizationID: "org-flag", ProjectID: "proj-flag"}, c)
	})

	t.Run("an empty flag keeps the environment value", func(t *testing.T) {
		t.Setenv(SCW_ACCESS_KEY_VAR, "SCWENVACCESSKEY00000")
		t.Setenv(SCW_SECRET_KEY_VAR, "env-secret")
		t.Setenv(SCW_ORGANIZATION_ID_VAR, "")
		t.Setenv(SCW_PROJECT_ID_VAR, "")
		c := GetCredentials(&inventory.Config{
			Credentials: []*vault.Credential{vault.NewPasswordCredential("", "flag-secret")},
		})
		assert.Equal(t, "SCWENVACCESSKEY00000", c.AccessKey)
		assert.Equal(t, "flag-secret", c.SecretKey)
	})
}

func TestGetZones(t *testing.T) {
	// Synthetic: zone option parsing; no target showed this.
	t.Setenv(SCW_ZONES_VAR, "nl-ams-1")
	assert.Equal(t, []string{"nl-ams-1"}, GetZones(&inventory.Config{}))
	assert.Equal(t, []string{"fr-par-1", "pl-waw-2"},
		GetZones(&inventory.Config{Options: map[string]string{OPTION_ZONES: " fr-par-1, ,pl-waw-2 "}}))

	t.Setenv(SCW_ZONES_VAR, "")
	assert.Nil(t, GetZones(&inventory.Config{}))
}

func TestGetRegions(t *testing.T) {
	// Synthetic: region option parsing; no target showed this.
	t.Setenv(SCW_REGIONS_VAR, "fr-par")
	assert.Equal(t, []string{"fr-par"}, GetRegions(&inventory.Config{}))
	assert.Equal(t, []string{"nl-ams", "pl-waw"},
		GetRegions(&inventory.Config{Options: map[string]string{OPTION_REGIONS: "nl-ams,pl-waw"}}))
}
