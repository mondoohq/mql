// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package inventory

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestPasswordSecret(t *testing.T) {
	conf := &Config{
		Credentials: []*vault.Credential{
			{Type: vault.CredentialType_bearer, User: "", Secret: []byte("not-a-password")},
			vault.NewPasswordCredential("", "the-token"),
			vault.NewPasswordCredential("admin-token", "the-admin-key"),
			vault.NewPasswordCredential("someone-else", "ignored"),
		},
	}

	assert.Equal(t, "the-token", conf.PasswordSecret(""))
	assert.Equal(t, "the-admin-key", conf.PasswordSecret("admin-token"))
	assert.Equal(t, "", conf.PasswordSecret("missing"))
	assert.Equal(t, "", (&Config{}).PasswordSecret(""))

	var nilConf *Config
	assert.Equal(t, "", nilConf.PasswordSecret(""))

	empty := &Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("", "")}}
	assert.Equal(t, "", empty.PasswordSecret(""), "an empty secret is not a token")
}
