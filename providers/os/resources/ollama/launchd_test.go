// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ollama

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseLaunchdServer(t *testing.T) {
	// Measured: ~/Library/LaunchAgents/sh.brew.ollama.plist of Homebrew
	// ollama 0.40.14 (`brew services start ollama`) on a macOS 27.2 VM,
	// 2026-12-05, after adding OLLAMA_HOST to its EnvironmentVariables.
	brew := map[string]any{
		"EnvironmentVariables": map[string]any{
			"OLLAMA_FLASH_ATTENTION": "1",
			"OLLAMA_HOST":            "0.0.0.0:11434",
			"OLLAMA_KV_CACHE_TYPE":   "q8_0",
		},
		"KeepAlive":              true,
		"Label":                  "sh.brew.ollama",
		"LimitLoadToSessionType": []any{"Aqua", "Background", "LoginWindow", "StandardIO", "System"},
		"ProgramArguments":       []any{"/opt/homebrew/opt/ollama/bin/ollama", "serve"},
		"RunAtLoad":              true,
		"StandardErrorPath":      "/opt/homebrew/var/log/ollama.log",
		"StandardOutPath":        "/opt/homebrew/var/log/ollama.log",
		"WorkingDirectory":       "/opt/homebrew/var",
	}
	srv, ok := ParseLaunchdServer(brew)
	require.True(t, ok)
	assert.Equal(t, "/opt/homebrew/opt/ollama/bin/ollama", srv.Binary)
	assert.Equal(t, map[string]string{
		"OLLAMA_FLASH_ATTENTION": "1",
		"OLLAMA_HOST":            "0.0.0.0:11434",
		"OLLAMA_KV_CACHE_TYPE":   "q8_0",
	}, srv.Env)
	assert.Equal(t, "", srv.UserName)

	// Synthetic: a daemon with Program and UserName, no environment.
	srv, ok = ParseLaunchdServer(map[string]any{
		"Program":          "/usr/local/bin/ollama",
		"ProgramArguments": []any{"ollama", "serve"},
		"UserName":         "_ollama",
	})
	require.True(t, ok)
	assert.Equal(t, "/usr/local/bin/ollama", srv.Binary)
	assert.Empty(t, srv.Env)
	assert.Equal(t, "_ollama", srv.UserName)

	// Synthetic: jobs that do not start the server.
	for name, job := range map[string]map[string]any{
		"disabled": {"Disabled": true, "ProgramArguments": []any{"/opt/homebrew/opt/ollama/bin/ollama", "serve"}},
		"runner":   {"ProgramArguments": []any{"/opt/homebrew/bin/ollama", "run", "llama3"}},
		"no args":  {"Program": "/opt/homebrew/bin/ollama"},
		"other":    {"ProgramArguments": []any{"/opt/homebrew/opt/nginx/bin/nginx", "-g", "daemon off;"}},
		"bad args": {"ProgramArguments": []any{"/opt/homebrew/bin/ollama", float64(1)}},
	} {
		_, ok := ParseLaunchdServer(job)
		assert.False(t, ok, name)
	}
}
