// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ollama

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAppSettingsEnv(t *testing.T) {
	exists := func(p string) bool { return p == "/Volumes/ext/models" }

	assert.Empty(t, AppSettings{}.Env(exists))
	assert.Equal(t, map[string]string{
		"OLLAMA_HOST":           "0.0.0.0",
		"OLLAMA_ORIGINS":        "*",
		"OLLAMA_MODELS":         "/Volumes/ext/models",
		"OLLAMA_CONTEXT_LENGTH": "32768",
	}, AppSettings{Expose: true, Browser: true, Models: "/Volumes/ext/models", ContextLength: 32768}.Env(exists))
	assert.Empty(t, AppSettings{Models: "/missing"}.Env(exists))
}

func TestAppDisablesCloud(t *testing.T) {
	off := &ServerSettings{DisableOllamaCloud: true}
	assert.True(t, AppDisablesCloud(nil, off))
	assert.False(t, AppDisablesCloud(map[string]string{"OLLAMA_NO_CLOUD": "1"}, off))
	assert.False(t, AppDisablesCloud(nil, &ServerSettings{}))
	assert.False(t, AppDisablesCloud(nil, nil))
}

func TestParseLaunchctlEnv(t *testing.T) {
	out := "OLLAMA_HOST=0.0.0.0:11434\x00OLLAMA_ORIGINS=\x00OLLAMA_REMOTES=a=b\x00OLLAMA_API_TOKEN=x\x00"
	assert.Equal(t, map[string]string{
		"OLLAMA_HOST":    "0.0.0.0:11434",
		"OLLAMA_REMOTES": "a=b",
	}, ParseLaunchctlEnv(out))
	assert.Empty(t, ParseLaunchctlEnv(""))
}

func TestEnvVarNamesAreConfigVars(t *testing.T) {
	for _, n := range EnvVarNames {
		assert.True(t, IsConfigVar(n), n)
	}
}
