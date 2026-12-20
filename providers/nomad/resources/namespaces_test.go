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

// Synthetic: from namespaces.json.
func TestNamespaces(t *testing.T) {
	f := newFakeNomad(t)
	list := testRoot(t, f).GetNamespaces()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	def := list.Data[0].(*mqlNomadNamespace)
	assert.Equal(t, "default", def.Name.Data)
	assert.Equal(t, []any{}, def.EnabledTaskDrivers.Data, "no capabilities block allows every driver")
	assert.Equal(t, map[string]any{}, def.Meta.Data)
	pool := def.GetDefaultNodePool()
	require.NoError(t, pool.Error)
	assert.True(t, pool.IsNull())

	prod := list.Data[1].(*mqlNomadNamespace)
	assert.Equal(t, "prod-quota", prod.Quota.Data)
	assert.Equal(t, []any{"docker", "exec"}, prod.EnabledTaskDrivers.Data)
	assert.Equal(t, []any{"raw_exec"}, prod.DisabledTaskDrivers.Data)
	assert.Equal(t, []any{"bridge"}, prod.EnabledNetworkModes.Data)
	assert.Equal(t, []any{"host"}, prod.DisabledNetworkModes.Data)
	assert.Equal(t, []any{"prod*"}, prod.AllowedNodePools.Data)
	assert.Equal(t, []any{}, prod.DeniedNodePools.Data)
	pool = prod.GetDefaultNodePool()
	require.NoError(t, pool.Error)
	assert.Equal(t, "prod", pool.Data.Name.Data)
}

// Synthetic: from node-pools.json.
func TestNodePools(t *testing.T) {
	f := newFakeNomad(t)
	root := testRoot(t, f)
	list := root.GetNodePools()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 3)

	all := list.Data[0].(*mqlNomadNodePool)
	assert.Equal(t, "all", all.Name.Data)
	assert.True(t, all.MemoryOversubscriptionEnabled.IsNull(), "no scheduler config: the cluster default, null")
	assert.Equal(t, "", all.SchedulerAlgorithm.Data)
	assert.Len(t, all.GetNodes().Data, 2, "the pool all holds every node")

	prod := list.Data[2].(*mqlNomadNodePool)
	assert.Equal(t, "spread", prod.SchedulerAlgorithm.Data)
	assert.False(t, prod.MemoryOversubscriptionEnabled.IsNull())
	assert.False(t, prod.MemoryOversubscriptionEnabled.Data)
	nodes := prod.GetNodes()
	require.NoError(t, nodes.Error)
	require.Len(t, nodes.Data, 1)
	assert.Equal(t, "client-1", nodes.Data[0].(*mqlNomadNode).Name.Data)
}

// Synthetic: from sentinel-policies.json.
func TestSentinelPolicies(t *testing.T) {
	f := newFakeNomad(t)
	list := testRoot(t, f).GetSentinelPolicies()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	p := list.Data[0].(*mqlNomadSentinelPolicy)
	assert.Equal(t, "submit-job", p.Scope.Data)
	assert.Equal(t, "hard-mandatory", p.EnforcementLevel.Data)
	assert.Contains(t, p.GetPolicy().Data, "privileged is not true")
}

// Synthetic: Nomad Community Edition answers 501 on the Sentinel endpoints
// (command/agent/http_ce.go), which is not applicable, not an empty list.
func TestSentinelPoliciesCommunityEdition(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/sentinel/policies", 501, "Nomad Enterprise only endpoint")
	list := testRoot(t, f).GetSentinelPolicies()
	require.Error(t, list.Error)
	assert.True(t, errors.Is(list.Error, llx.ErrNotApplicable))
}

// Synthetic: from namespaces.json and node-pools.json.
func TestInitNomadNamespaceAndNodePool(t *testing.T) {
	f := newFakeNomad(t)
	root := testRoot(t, f)
	rt := root.MqlRuntime

	_, ns, err := initNomadNamespace(rt, map[string]*llx.RawData{"name": llx.StringData("prod")})
	require.NoError(t, err)
	assert.Equal(t, "prod", ns.(*mqlNomadNamespace).Name.Data)
	_, _, err = initNomadNamespace(rt, map[string]*llx.RawData{"name": llx.StringData("staging")})
	assert.ErrorContains(t, err, `nomad.namespace with name "staging" not found`)

	_, pool, err := initNomadNodePool(rt, map[string]*llx.RawData{"name": llx.StringData("all")})
	require.NoError(t, err)
	assert.Equal(t, "all", pool.(*mqlNomadNodePool).Name.Data)
	_, _, err = initNomadNodePool(rt, map[string]*llx.RawData{"name": llx.StringData("gpu")})
	assert.ErrorContains(t, err, `nomad.nodePool with name "gpu" not found`)
}
