// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestPasswordCredential(t *testing.T) {
	conf := &inventory.Config{
		Credentials: []*vault.Credential{
			{Type: vault.CredentialType_bearer, User: "", Secret: []byte("not-a-password")},
			vault.NewPasswordCredential("", "the-token"),
			vault.NewPasswordCredential(AdminTokenOption, "the-admin-key"),
			vault.NewPasswordCredential("someone-else", "ignored"),
		},
	}

	assert.Equal(t, "the-token", passwordCredential(conf, ""))
	assert.Equal(t, "the-admin-key", passwordCredential(conf, AdminTokenOption))
	assert.Equal(t, "", passwordCredential(conf, "missing"))
	assert.Equal(t, "", passwordCredential(&inventory.Config{}, ""))

	empty := &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("", "")}}
	assert.Equal(t, "", passwordCredential(empty, ""), "an empty secret is not a token")
}
