// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Synthetic: connection options as discovery stamps them on a child asset.
func TestSubAssetPlatform(t *testing.T) {
	tests := []struct {
		name       string
		opts       map[string]string
		platform   string
		platformID string
		assetName  string
	}{
		{
			name:       "app",
			opts:       map[string]string{OptionAccount: "acct-1", OptionApp: "app-1"},
			platform:   "digitalocean-app",
			platformID: "//platformid.api.mondoo.app/runtime/digitalocean/account/acct-1/app/app-1",
			assetName:  "app-1",
		},
		{
			name:       "functions namespace",
			opts:       map[string]string{OptionAccount: "acct-1", OptionFunctionNamespace: "fn-1"},
			platform:   "digitalocean-function-namespace",
			platformID: "//platformid.api.mondoo.app/runtime/digitalocean/account/acct-1/function-namespace/fn-1",
			assetName:  "fn-1",
		},
		{
			name:       "micro droplet",
			opts:       map[string]string{OptionAccount: "acct-1", OptionMicroDroplet: "md-1"},
			platform:   "digitalocean-micro-droplet",
			platformID: "//platformid.api.mondoo.app/runtime/digitalocean/account/acct-1/micro-droplet/md-1",
			assetName:  "md-1",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := &DigitaloceanConnection{Conf: &inventory.Config{Options: test.opts}}
			p, id, name := c.SubAssetPlatform()
			require.NotNil(t, p)
			assert.Equal(t, test.platform, p.Name)
			assert.Equal(t, test.platformID, id)
			assert.Equal(t, test.assetName, name)
		})
	}

	t.Run("plain account connection", func(t *testing.T) {
		c := &DigitaloceanConnection{Conf: &inventory.Config{Options: map[string]string{OptionAccount: "acct-1"}}}
		p, id, _ := c.SubAssetPlatform()
		assert.Nil(t, p)
		assert.Empty(t, id)
	})
}
