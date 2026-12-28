// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package gcpsecretmanager

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: secrets as they are stored in Secret Manager. The value is used
// as it is, JSON included, like in the other vaults for plain values.
func TestNewSecretCredential(t *testing.T) {
	for _, data := range []string{"super-secret", `{"user": "admin"}`} {
		cred, err := newSecret("ssh-password", []byte(data)).Credential()
		require.NoError(t, err)
		assert.Equal(t, "ssh-password", cred.SecretId)
		assert.Equal(t, data, string(cred.Secret))
		// the inventory sets the type
		assert.Equal(t, vault.CredentialType_undefined, cred.Type)
	}
}
