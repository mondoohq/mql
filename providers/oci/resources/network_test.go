// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestOciSecurityListInternetIngress(t *testing.T) {
	// Synthetic: a security list shaped after OCI's default security list
	// (SSH from anywhere, ICMP from anywhere) plus a rule from a private range.
	set := func(s string) plugin.TValue[string] { return plugin.TValue[string]{Data: s, State: plugin.StateIsSet} }
	port := func(p int64) plugin.TValue[int64] { return plugin.TValue[int64]{Data: p, State: plugin.StateIsSet} }
	rule := func(protocol, source string, dst int64) *mqlOciNetworkSecurityRule {
		r := &mqlOciNetworkSecurityRule{}
		r.Direction, r.SourceType, r.Source, r.Protocol = set("INGRESS"), set("CIDR_BLOCK"), set(source), set(protocol)
		if dst > 0 {
			r.DestinationPortMin, r.DestinationPortMax = port(dst), port(dst)
		} else {
			null := plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}
			r.DestinationPortMin, r.DestinationPortMax = null, null
		}
		return r
	}
	list := func(rules ...any) *mqlOciNetworkSecurityList {
		sl := &mqlOciNetworkSecurityList{MqlRuntime: &plugin.Runtime{}}
		sl.IngressRules = plugin.TValue[[]any]{Data: rules, State: plugin.StateIsSet}
		return sl
	}

	ssh := rule("6", "0.0.0.0/0", 22)
	icmp := rule("1", "0.0.0.0/0", 0)
	private := rule("6", "10.0.0.0/16", 443)

	open := list(ssh, icmp, private)
	rules := open.GetInternetIngressRules()
	require.NoError(t, rules.Error)
	assert.Equal(t, []any{ssh}, rules.Data, "only the TCP rule from anywhere opens a port")
	allows := open.GetAllowsInternetIngress()
	require.NoError(t, allows.Error)
	assert.True(t, allows.Data)

	closed := list(icmp, private)
	allows = closed.GetAllowsInternetIngress()
	require.NoError(t, allows.Error)
	assert.False(t, allows.Data, "ICMP from anywhere and a private range open no port")

	empty := list()
	allows = empty.GetAllowsInternetIngress()
	require.NoError(t, allows.Error)
	assert.False(t, allows.Data, "a list with no ingress rules admits nothing on its own")
}
