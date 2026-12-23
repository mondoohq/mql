// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// consulWithSelf is a root resource whose self report was already read.
func consulWithSelf(self *agentSelf) *mqlConsul {
	r := &mqlConsul{}
	r.self = self
	r.selfOnce.done = true
	return r
}

// Synthetic: the agent-self fixtures, shaped after the Consul 1.20.1 API
// documentation, and reports of older agents; no live agent showed them.
func TestAgentListeners(t *testing.T) {
	r := consulWithSelf(loadAgentSelf(t, "agent-self-open.json"))
	assert.Equal(t, []any{"127.0.0.1:8500"}, r.GetHttpAddresses().Data)
	https := r.GetHttpsAddresses()
	assert.False(t, https.IsNull(), "a listener that is off is empty, not unknown")
	assert.Empty(t, https.Data)
	assert.True(t, r.GetUiEnabled().Data)
	assert.False(t, r.GetRemoteScriptChecksEnabled().Data)

	r = consulWithSelf(loadAgentSelf(t, "agent-self-hardened.json"))
	ui := r.GetUiEnabled()
	assert.False(t, ui.IsNull())
	assert.False(t, ui.Data)

	self, err := decodeAgentSelf(map[string]map[string]any{"DebugConfig": {
		"HTTPAddrs":                []any{"tcp://[::1]:8500", "unix:///run/consul.sock"},
		"EnableUI":                 true,
		"EnableRemoteScriptChecks": true,
	}})
	require.NoError(t, err)
	r = consulWithSelf(self)
	assert.Equal(t, []any{"[::1]:8500", "unix:///run/consul.sock"}, r.GetHttpAddresses().Data)
	assert.True(t, r.GetUiEnabled().Data, "the key of Consul before 1.9")
	assert.True(t, r.GetRemoteScriptChecksEnabled().Data)
}

// Synthetic: a report without these settings; no agent showed it.
func TestAgentListenersNotReported(t *testing.T) {
	self, err := decodeAgentSelf(map[string]map[string]any{"DebugConfig": {}})
	require.NoError(t, err)
	r := consulWithSelf(self)
	assert.True(t, r.GetHttpAddresses().IsNull())
	assert.True(t, r.GetHttpsAddresses().IsNull())
	assert.True(t, r.GetUiEnabled().IsNull())
	assert.True(t, r.GetRemoteScriptChecksEnabled().IsNull())
}
