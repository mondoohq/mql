// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: from agent-self.json, a hardened server.
func TestAgent(t *testing.T) {
	f := newFakeNomad(t)
	rt := f.runtime(nil)
	res, err := NewResource(rt, "nomad.agent", map[string]*llx.RawData{})
	require.NoError(t, err)
	agent := res.(*mqlNomadAgent)

	assert.Equal(t, "server-1", agent.Name.Data)
	assert.Equal(t, "1.11.0", agent.Version.Data)
	assert.True(t, agent.ServerEnabled.Data)
	assert.True(t, agent.AclEnabled.Data)
	assert.Equal(t, int64(60), agent.AclTokenMinExpirationTtlSeconds.Data)
	assert.Equal(t, []any{"127.0.0.1:4646", "10.0.0.11:4646"}, agent.HttpAddresses.Data)
	assert.True(t, agent.TlsHttpEnabled.Data)
	assert.True(t, agent.TlsRpcEnabled.Data)
	assert.True(t, agent.TlsVerifyServerHostname.Data)
	assert.False(t, agent.TlsVerifyHttpsClient.Data)
	assert.Equal(t, "tls12", agent.TlsMinVersion.Data)
	assert.True(t, agent.GetGossipEncryptionEnabled().Data)
	assert.Equal(t, int64(3), agent.BootstrapExpect.Data)

	srv := agent.GetServer()
	require.NoError(t, srv.Error)
	require.NotNil(t, srv.Data)
	assert.Equal(t, "server-1.global", srv.Data.Name.Data)

	// A second lookup reuses the answer of /v1/agent/self.
	_, err = NewResource(rt, "nomad.agent", map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, 1, f.hitCount("/v1/agent/self"))
}

// Synthetic: a client-only agent has no serf pool and no server member.
func TestAgentClient(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/agent/self", 200, `{"config":{"NodeName":"client-7","Region":"global","Client":{"Enabled":true},"Server":{"Enabled":false}},"member":{},"stats":{"client":{}}}`)
	res, err := NewResource(f.runtime(nil), "nomad.agent", map[string]*llx.RawData{})
	require.NoError(t, err)
	agent := res.(*mqlNomadAgent)
	assert.True(t, agent.ClientEnabled.Data)
	gossip := agent.GetGossipEncryptionEnabled()
	require.NoError(t, gossip.Error)
	assert.True(t, gossip.IsNull(), "a client does not gossip: null, not false")
	srv := agent.GetServer()
	require.NoError(t, srv.Error)
	assert.True(t, srv.IsNull())
	assert.False(t, agent.TlsHttpEnabled.Data)
}

// Synthetic: a token without agent:read cannot read the agent.
func TestAgentForbidden(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/agent/self", 403, "Permission denied")
	_, err := NewResource(f.runtime(nil), "nomad.agent", map[string]*llx.RawData{})
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden), "%T %v", err, err)
}

// Synthetic: from agent-members.json, servers of two regions.
func TestServers(t *testing.T) {
	f := newFakeNomad(t)
	servers := testRoot(t, f).GetServers()
	require.NoError(t, servers.Error)
	require.Len(t, servers.Data, 3)

	names := []string{}
	for _, s := range servers.Data {
		names = append(names, s.(*mqlNomadServer).Name.Data)
	}
	assert.Equal(t, []string{"server-1.eu", "server-1.global", "server-2.global"}, names,
		"the same short name in two regions stays two servers")

	eu := servers.Data[0].(*mqlNomadServer)
	assert.Equal(t, "eu", eu.Region.Data)
	assert.Equal(t, "eu-west", eu.Datacenter.Data)
	assert.Equal(t, "failed", eu.Status.Data)
	assert.Equal(t, "1.10.5", eu.Version.Data)
	assert.True(t, eu.Bootstrap.Data)
	assert.Equal(t, int64(0), eu.BootstrapExpect.Data)

	g := servers.Data[1].(*mqlNomadServer)
	assert.Equal(t, "10.0.0.11", g.Address.Data)
	assert.Equal(t, int64(4648), g.Port.Data)
	assert.Equal(t, "3", g.RaftVersion.Data)
	assert.False(t, g.Bootstrap.Data)
	assert.Equal(t, int64(3), g.BootstrapExpect.Data)
}
