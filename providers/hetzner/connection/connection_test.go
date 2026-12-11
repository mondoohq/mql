// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Synthetic: made-up tokens against a made-up hcloud CLI config. The expected
// hash is the first 8 bytes of sha256("other-token"), computed with shasum.
func TestProjectName(t *testing.T) {
	newConn := func(t *testing.T, token string) *HetznerConnection {
		conn, err := NewHetznerConnection(0, &inventory.Asset{}, &inventory.Config{
			Options: map[string]string{OPTION_TOKEN: token},
		})
		require.NoError(t, err)
		return conn
	}

	t.Run("token of a context is named after the context", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, twoContextConfig))
		assert.Equal(t, "staging", newConn(t, "staging-token").ProjectName())
	})

	t.Run("token of no context falls back to the token hash", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, twoContextConfig))
		conn := newConn(t, "other-token")
		assert.Equal(t, "6c67163bbed989f2", conn.ProjectName())
		assert.Equal(t, PlatformIdHetznerProject+"6c67163bbed989f2", conn.Identifier())
	})

	t.Run("missing config falls back to the token hash", func(t *testing.T) {
		isolateCLIConfig(t, filepath.Join(t.TempDir(), "absent.toml"))
		assert.Equal(t, "6c67163bbed989f2", newConn(t, "other-token").ProjectName())
	})

	t.Run("unparsable config falls back to the token hash", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, "[[contexts]\nname = "))
		assert.Equal(t, "6c67163bbed989f2", newConn(t, "other-token").ProjectName())
	})
}
