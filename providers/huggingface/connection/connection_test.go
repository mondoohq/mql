// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: inventory shapes the CLI, a hosted scan and older inventories
// produce; no target is needed to read a token.
func TestConnectionToken(t *testing.T) {
	t.Setenv("HF_TOKEN", "hf_env")

	credential := &inventory.Config{
		Options:     map[string]string{TokenOption: "hf_option"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "hf_credential")},
	}
	assert.Equal(t, "hf_credential", connectionToken(credential), "a credential wins over the option and the environment")

	option := &inventory.Config{Options: map[string]string{TokenOption: "hf_option"}}
	assert.Equal(t, "hf_option", connectionToken(option), "older inventories keep the token option")

	empty := &inventory.Config{
		Options:     map[string]string{},
		Credentials: []*vault.Credential{nil, vault.NewPasswordCredential("", "")},
	}
	assert.Equal(t, "hf_env", connectionToken(empty), "a nil or empty credential falls back to HF_TOKEN")

	t.Setenv("HF_TOKEN", "")
	assert.Equal(t, "", connectionToken(empty), "no token scans public data only")
}
