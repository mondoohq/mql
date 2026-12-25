// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadAgentSelf(t *testing.T, file string) *api.AgentSelf {
	t.Helper()
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	var self api.AgentSelf
	require.NoError(t, json.Unmarshal(data, &self))
	return &self
}

// Synthetic: from https://developer.hashicorp.com/nomad/api-docs/agent#query-self,
// a hardened server.
func TestDecodeAgentSelfServer(t *testing.T) {
	info, err := DecodeAgentSelf(loadAgentSelf(t, "testdata/agent-self-server.json"))
	require.NoError(t, err)

	assert.Equal(t, "server-1", info.Name)
	assert.Equal(t, "global", info.Region)
	assert.Equal(t, "dc1", info.Datacenter)
	assert.Equal(t, "1.11.0", info.Version)
	assert.True(t, info.ServerEnabled)
	assert.False(t, info.ClientEnabled)
	assert.Equal(t, int64(3), info.BootstrapExpect)
	assert.Equal(t, "global", info.AuthoritativeRegion)

	assert.True(t, info.ACLEnabled)
	assert.Equal(t, 30*time.Second, info.ACLTokenTTL)
	assert.Equal(t, time.Minute, info.ACLTokenMinExpirationTTL)
	assert.Equal(t, 90*24*time.Hour, info.ACLTokenMaxExpirationTTL)

	assert.True(t, info.TLSHTTP)
	assert.True(t, info.TLSRPC)
	assert.True(t, info.TLSVerifyServerHostname)
	assert.False(t, info.TLSVerifyHTTPSClient)
	assert.Equal(t, "tls12", info.TLSMinVersion)

	require.NotNil(t, info.GossipEncrypted)
	assert.True(t, *info.GossipEncrypted)
	assert.False(t, info.AuditEnabled, "an unset audit block is off")
	assert.Equal(t, "server-1.global", info.MemberName)
}

// Synthetic: a client-only agent of Nomad Enterprise without TLS, with the
// debug endpoints and audit logging on.
func TestDecodeAgentSelfClient(t *testing.T) {
	info, err := DecodeAgentSelf(loadAgentSelf(t, "testdata/agent-self-client.json"))
	require.NoError(t, err)

	assert.Equal(t, "1.10.5-dev+ent", info.Version)
	assert.False(t, info.ServerEnabled)
	assert.True(t, info.ClientEnabled)
	assert.True(t, info.EnableDebug)
	assert.True(t, info.AuditEnabled)
	assert.False(t, info.ACLEnabled)
	assert.False(t, info.TLSHTTP, "no TLS block means TLS is off")
	assert.False(t, info.TLSRPC)
	assert.Nil(t, info.GossipEncrypted, "a client does not gossip, so the answer is null, not false")
	assert.Equal(t, "", info.MemberName)
}

// Synthetic: gossip without a key reports false, not null.
func TestDecodeAgentSelfGossipOff(t *testing.T) {
	self := loadAgentSelf(t, "testdata/agent-self-server.json")
	self.Stats["serf"]["encrypted"] = "false"
	info, err := DecodeAgentSelf(self)
	require.NoError(t, err)
	require.NotNil(t, info.GossipEncrypted)
	assert.False(t, *info.GossipEncrypted)
}

func TestDecodeAgentSelfNil(t *testing.T) {
	_, err := DecodeAgentSelf(nil)
	assert.Error(t, err)
}

// Synthetic: listen settings in the shape of command/agent.Config; no running
// agent produced them.
func TestDecodeAgentSelfHTTPAddresses(t *testing.T) {
	ports := map[string]any{"HTTP": 4646}
	for name, tt := range map[string]struct {
		config map[string]any
		want   []string
	}{
		"several addresses": {map[string]any{"BindAddr": "0.0.0.0", "Addresses": map[string]any{"HTTP": "127.0.0.1 ::1"}, "Ports": ports}, []string{"127.0.0.1:4646", "[::1]:4646"}},
		"bind address only": {map[string]any{"BindAddr": "0.0.0.0", "Addresses": map[string]any{"HTTP": ""}, "Ports": ports}, []string{"0.0.0.0:4646"}},
		"without a port":    {map[string]any{"BindAddr": "0.0.0.0"}, []string{"0.0.0.0"}},
		"not reported":      {map[string]any{"Ports": ports}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			info, err := DecodeAgentSelf(&api.AgentSelf{Config: tt.config})
			require.NoError(t, err)
			assert.Equal(t, tt.want, info.HTTPAddresses)
		})
	}
}
