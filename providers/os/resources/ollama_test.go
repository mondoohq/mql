// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Measured: ~/Library/LaunchAgents/sh.brew.ollama.plist of Homebrew ollama
// 0.40.14 (`brew services start ollama`) on a macOS 27.2 VM, 2026-12-05,
// after adding OLLAMA_HOST to its EnvironmentVariables. Its server listened
// on *.11434.
const ollamaBrewAgentPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>EnvironmentVariables</key>
	<dict>
		<key>OLLAMA_FLASH_ATTENTION</key>
		<string>1</string>
		<key>OLLAMA_HOST</key>
		<string>0.0.0.0:11434</string>
		<key>OLLAMA_KV_CACHE_TYPE</key>
		<string>q8_0</string>
	</dict>
	<key>KeepAlive</key>
	<true/>
	<key>Label</key>
	<string>sh.brew.ollama</string>
	<key>ProgramArguments</key>
	<array>
		<string>/opt/homebrew/opt/ollama/bin/ollama</string>
		<string>serve</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>WorkingDirectory</key>
	<string>/opt/homebrew/var</string>
</dict>
</plist>
`

func ollamaMacRuntime(t *testing.T, files map[string]string) *plugin.Runtime {
	t.Helper()
	mem := afero.NewMemMapFs()
	for p, content := range files {
		writeMemFSFile(t, mem, p, []byte(content))
	}
	rt := memFSRuntimeOn(t, mem, &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}})
	seedUsersCache(t, rt, &mqlUser{
		Name: plugin.TValue[string]{Data: "admin", State: plugin.StateIsSet},
		Home: plugin.TValue[string]{Data: "/Users/admin", State: plugin.StateIsSet},
		Uid:  plugin.TValue[int64]{Data: 501, State: plugin.StateIsSet},
	})
	return rt
}

func TestOllamaConfigMacLaunchAgent(t *testing.T) {
	const agent = "/Users/admin/Library/LaunchAgents/sh.brew.ollama.plist"
	cfg := ollamaConfOf(t, ollamaMacRuntime(t, map[string]string{
		agent:                                 ollamaBrewAgentPlist,
		"/opt/homebrew/opt/ollama/bin/ollama": "\xcf\xfa\xed\xfe",
	}))
	require.NoError(t, cfg.GetBindAddress().Error)
	assert.Equal(t, "0.0.0.0", cfg.GetBindAddress().Data)
	assert.True(t, cfg.GetListensOnAllInterfaces().Data)
	assert.True(t, cfg.GetFlashAttention().Data)
	assert.Equal(t, "q8_0", cfg.GetKvCacheType().Data)
	assert.Equal(t, agent, cfg.GetVariableSources().Data["OLLAMA_HOST"])
	assert.Equal(t, []any{agent}, cfg.GetFiles().Data)
	assert.Equal(t, "/opt/homebrew/opt/ollama/bin/ollama", cfg.GetBinaryPath().Data)
	assert.True(t, cfg.GetInstalled().Data)
}

func TestOllamaConfigMacLaunchDaemon(t *testing.T) {
	// Synthetic: the same job installed as a daemon (`sudo brew services`),
	// which runs as root, next to an unparsable user agent.
	cfg := ollamaConfOf(t, ollamaMacRuntime(t, map[string]string{
		"/Library/LaunchDaemons/homebrew.mxcl.ollama.plist": ollamaBrewAgentPlist,
		"/Users/admin/Library/LaunchAgents/other.plist":     `{}`,
	}))
	assert.Equal(t, "0.0.0.0", cfg.GetBindAddress().Data)
	assert.Equal(t, []any{"/Library/LaunchDaemons/homebrew.mxcl.ollama.plist"}, cfg.GetFiles().Data)
}

func TestOllamaConfigMacAppWithoutJob(t *testing.T) {
	// Synthetic: only the application bundle; nothing declares an
	// environment, so Ollama's defaults apply.
	cfg := ollamaConfOf(t, ollamaMacRuntime(t, map[string]string{
		"/Applications/Ollama.app/Contents/Resources/ollama":  "\xcf\xfa\xed\xfe",
		"/Users/admin/Library/LaunchAgents/com.example.plist": `<?xml version="1.0"?><plist version="1.0"><dict><key>ProgramArguments</key><array><string>/usr/bin/true</string></array></dict></plist>`,
	}))
	assert.True(t, cfg.GetInstalled().Data)
	assert.Equal(t, "127.0.0.1", cfg.GetBindAddress().Data)
	assert.Empty(t, cfg.GetFiles().Data)
}
