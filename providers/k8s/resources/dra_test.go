// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

// draTaintRulesRoot loads testdata/dra_taint_rules.yaml.
// Synthetic: the fixture describes the mix it holds; no cluster showed it.
func draTaintRulesRoot(t *testing.T) *mqlK8s {
	t.Helper()
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/dra_taint_rules.yaml"),
		map[string]string{shared.OPTION_NAMESPACE: ""})
	obj, err := NewResource(runtime, "k8s", map[string]*llx.RawData{})
	require.NoError(t, err)
	return obj.(*mqlK8s)
}

func draTaintRulesByName(t *testing.T, root *mqlK8s) map[string]*mqlK8sDeviceTaintRule {
	t.Helper()
	rules := root.GetDeviceTaintRules()
	require.NoError(t, rules.Error)
	out := map[string]*mqlK8sDeviceTaintRule{}
	for _, r := range rules.Data {
		rule := r.(*mqlK8sDeviceTaintRule)
		out[rule.Name.Data] = rule
	}
	return out
}

func TestDeviceTaintRules(t *testing.T) {
	rules := draTaintRulesByName(t, draTaintRulesRoot(t))
	require.Len(t, rules, 4)

	drain := rules["drain-node-b"]
	assert.Equal(t, "gpu.example.com", drain.Driver.Data)
	assert.Equal(t, "node-b", drain.Pool.Data)
	assert.NotZero(t, drain.Device.State&plugin.StateIsNull, "unset device is null")
	assert.False(t, drain.SelectsAllDevices.Data)
	assert.Equal(t, "example.com/maintenance", drain.TaintKey.Data)
	assert.Equal(t, "drain", drain.TaintValue.Data)
	assert.Equal(t, "NoExecute", drain.TaintEffect.Data)
	require.NotNil(t, drain.TaintTimeAdded.Data)
	assert.True(t, drain.TaintTimeAdded.Data.Equal(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)))
	require.Len(t, drain.Conditions.Data, 1)

	assert.True(t, rules["freeze-all"].SelectsAllDevices.Data)
	assert.False(t, rules["no-selector"].SelectsAllDevices.Data, "no selector matches no device")
	assert.NotZero(t, rules["no-selector"].Driver.State&plugin.StateIsNull)
	assert.Nil(t, rules["bad-gpu-1"].TaintTimeAdded.Data)

	slicesOf := func(name string) []string {
		s := rules[name].GetResourceSlices()
		require.NoError(t, s.Error)
		return mqlResourceNames(t, s.Data)
	}
	assert.Equal(t, []string{"node-b-gpu"}, slicesOf("drain-node-b"))
	assert.Equal(t, []string{"node-b-gpu"}, slicesOf("bad-gpu-1"), "only node-b publishes gpu-1")
	// Measured: kind cluster, Kubernetes v1.38.0, 2026-12-17. A rule with
	// all: true listed only the device slice of a pool, not its counter slice.
	assert.Equal(t, []string{"node-a-gpu", "node-b-gpu", "shared-nic"}, slicesOf("freeze-all"))
	assert.Empty(t, slicesOf("no-selector"))
}

func TestResourceSliceTaintRulesAndCounters(t *testing.T) {
	root := draTaintRulesRoot(t)
	slices := root.GetResourceSlices()
	require.NoError(t, slices.Error)
	byName := map[string]*mqlK8sResourceslice{}
	for _, s := range slices.Data {
		byName[s.(*mqlK8sResourceslice).Name.Data] = s.(*mqlK8sResourceslice)
	}

	rulesOf := func(name string) []string {
		r := byName[name].GetTaintRules()
		require.NoError(t, r.Error)
		return mqlResourceNames(t, r.Data)
	}
	assert.Equal(t, []string{"freeze-all"}, rulesOf("node-a-gpu"))
	assert.Equal(t, []string{"bad-gpu-1", "drain-node-b", "freeze-all"}, rulesOf("node-b-gpu"))

	assert.Empty(t, rulesOf("node-a-counters"), "a counter-only slice publishes no device to taint")

	counters := byName["node-a-counters"]
	require.Len(t, counters.SharedCounters.Data, 1)
	assert.Equal(t, "gpu-0-memory", counters.SharedCounters.Data[0].(map[string]any)["name"])
	assert.Empty(t, counters.Devices.Data)

	a := byName["node-a-gpu"]
	assert.Empty(t, a.SharedCounters.Data)
	device := a.Devices.Data[0].(map[string]any)
	consumes, ok := device["consumesCounters"].([]any)
	require.True(t, ok, "consumesCounters is a list")
	require.Len(t, consumes, 1)
	assert.Equal(t, "gpu-0-memory", consumes[0].(map[string]any)["counterSet"])
	assert.Empty(t, byName["shared-nic"].SharedCounters.Data)
}
