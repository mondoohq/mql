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

func TestNewJumpcloudConnectionBaseURL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options map[string]string
		want    string
	}{
		{"no options", nil, DefaultBaseURL},
		{"us region", map[string]string{"region": "us"}, DefaultBaseURL},
		{"eu region", map[string]string{"region": "eu"}, EUBaseURL},
		{"url wins over region", map[string]string{"region": "eu", "url": "http://127.0.0.1:8080/api/"}, "http://127.0.0.1:8080/api"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &inventory.Config{
				Type:        ConnectionType,
				Options:     tc.options,
				Credentials: []*vault.Credential{vault.NewPasswordCredential("", "key")},
			}
			conn, err := NewJumpcloudConnection(1, &inventory.Asset{}, conf)
			require.NoError(t, err)
			assert.Equal(t, tc.want, conn.Client().baseURL)
		})
	}

	_, err := NewJumpcloudConnection(1, &inventory.Asset{}, &inventory.Config{
		Type:        ConnectionType,
		Options:     map[string]string{"region": "mars"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "key")},
	})
	assert.Error(t, err)
}
