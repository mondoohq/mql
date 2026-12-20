// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the same VPC returned by two zone endpoints.
func TestUniqueVpcsKeepsFirstSighting(t *testing.T) {
	out := uniqueVpcs([]zoned[v3.ListVpcEntry]{
		{zone: "ch-gva-2", item: v3.ListVpcEntry{ID: "v1"}},
		{zone: "de-fra-1", item: v3.ListVpcEntry{ID: "v1"}},
		{zone: "de-fra-1", item: v3.ListVpcEntry{ID: "v2"}},
	})
	require.Len(t, out, 2)
	assert.Equal(t, "ch-gva-2", out[0].zone)
	assert.Equal(t, v3.UUID("v2"), out[1].item.ID)
}

// Synthetic: a ListVpcs entry as the API encodes it; no live VPC was read.
func TestVpcArgs(t *testing.T) {
	var res v3.ListVpcsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"vpcs": [{
		"id": "v1", "name": "main", "default": true, "labels": {"env": "prod"},
		"created-at": "2026-01-02T03:04:05Z",
		"dhcp-options": {"dns-servers": ["10.0.0.2"], "ntp-servers": ["10.0.0.3"], "domain-search": ["example.internal"]}
	}]}`), &res))
	args := vpcArgs(res.Vpcs[0])
	assert.Equal(t, "exoscale.vpc/v1", args["__id"].Value)
	assert.Equal(t, true, args["isDefault"].Value)
	assert.Equal(t, map[string]any{"env": "prod"}, args["labels"].Value)
	assert.NotNil(t, args["createdAt"].Value)
	assert.Equal(t, []any{"10.0.0.2"}, args["dnsServers"].Value)
	assert.Equal(t, []any{"10.0.0.3"}, args["ntpServers"].Value)
	assert.Equal(t, []any{"example.internal"}, args["domainSearch"].Value)
}

// Synthetic: a VPC without the optional fields.
func TestVpcArgsAbsentValues(t *testing.T) {
	args := vpcArgs(v3.ListVpcEntry{ID: "v1"})
	assert.Nil(t, args["isDefault"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Equal(t, []any{}, args["dnsServers"].Value)
}

// Synthetic: a ListSubnets entry as the API encodes it.
func TestSubnetArgs(t *testing.T) {
	var res v3.ListSubnetsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"subnets": [{
		"id": "s1", "name": "app", "address-space": "private", "ipv4-block": "10.1.0.0/24"
	}]}`), &res))
	args := subnetArgs(res.Subnets[0])
	assert.Equal(t, "exoscale.vpc.subnet/s1", args["__id"].Value)
	assert.Equal(t, "private", args["addressSpace"].Value)
	assert.Equal(t, "10.1.0.0/24", args["ipv4Block"].Value)
	assert.Nil(t, args["createdAt"].Value)
}
