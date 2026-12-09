// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestFindVaultVars(t *testing.T) {
	// Measured: header lines from ansible-vault encrypt_string, ansible-core
	// 2.19.14, 2026-12-09 (with and without --vault-id). Payload bodies are
	// shortened. Synthetic: the nested mapping, the sequence and the payload
	// without a header.
	doc := `
plain: value
api_token: !vault |
  $ANSIBLE_VAULT;1.2;AES256;prod
  3731316431303439623732326137336134
db:
  password: !vault |
    $ANSIBLE_VAULT;1.1;AES256
    3738633166303035326461373762643632
users:
  - name: alice
    secret: !vault "not a vault payload"
`
	var node yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(doc), &node))

	vars := findVaultVars(&node, "")
	require.Len(t, vars, 3)

	assert.Equal(t, &VaultVariable{Key: "api_token", Format: "1.2", Cipher: "AES256", VaultID: "prod"}, vars[0])
	assert.Equal(t, &VaultVariable{Key: "db.password", Format: "1.1", Cipher: "AES256"}, vars[1])
	assert.Equal(t, &VaultVariable{Key: "users[0].secret"}, vars[2])
}

func TestParseInlineVaultHeader(t *testing.T) {
	tests := []struct {
		name, payload, format, cipher, vaultID string
	}{
		// Measured: ansible-vault encrypt_string, ansible-core 2.19.14, 2026-12-09.
		{"vault-id", "$ANSIBLE_VAULT;1.2;AES256;prod\n3731\n", "1.2", "AES256", "prod"},
		{"no vault-id", "$ANSIBLE_VAULT;1.1;AES256\n3738\n", "1.1", "AES256", ""},
		// Synthetic: no target showed these.
		{"leading whitespace and CRLF", "\n  $ANSIBLE_VAULT;1.1;AES256\r\n3738", "1.1", "AES256", ""},
		{"header only", "$ANSIBLE_VAULT;1.1;AES256", "1.1", "AES256", ""},
		{"not a vault payload", "plaintext;1.1;AES256", "", "", ""},
		{"empty", "", "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			format, cipher, vaultID := parseInlineVaultHeader(tc.payload)
			assert.Equal(t, tc.format, format)
			assert.Equal(t, tc.cipher, cipher)
			assert.Equal(t, tc.vaultID, vaultID)
		})
	}
}
