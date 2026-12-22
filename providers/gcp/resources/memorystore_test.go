// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"cloud.google.com/go/memorystore/apiv1/memorystorepb"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestMemorystoreCertificateAuthorityRequest(t *testing.T) {
	// Measured: Memorystore for Valkey instance in us-central1, 2026-12-10. The
	// API answered 404 for .../instances/<i>/certificateAuthority/certificateAuthority
	// and returned the CA for the bare instance name.
	req := memorystoreCertificateAuthorityRequest("projects/p/locations/us-central1/instances/mqlv1210-valkey")
	assert.Equal(t, "projects/p/locations/us-central1/instances/mqlv1210-valkey", req.GetName())
}

func TestMemorystoreEndpointNetworks(t *testing.T) {
	// Synthetic: no instance with Private Service Connect endpoints was scanned.
	t.Run("no endpoints", func(t *testing.T) {
		assert.Nil(t, memorystoreEndpointNetworks(&memorystorepb.Instance{}))
		assert.Nil(t, memorystoreEndpointNetworks(nil))
	})

	t.Run("auto and user-created connections, deduplicated", func(t *testing.T) {
		auto := func(network string) *memorystorepb.Instance_ConnectionDetail {
			return &memorystorepb.Instance_ConnectionDetail{Connection: &memorystorepb.Instance_ConnectionDetail_PscAutoConnection{
				PscAutoConnection: &memorystorepb.PscAutoConnection{Network: network},
			}}
		}
		user := func(network string) *memorystorepb.Instance_ConnectionDetail {
			return &memorystorepb.Instance_ConnectionDetail{Connection: &memorystorepb.Instance_ConnectionDetail_PscConnection{
				PscConnection: &memorystorepb.PscConnection{Network: network},
			}}
		}
		inst := &memorystorepb.Instance{Endpoints: []*memorystorepb.Instance_InstanceEndpoint{
			{Connections: []*memorystorepb.Instance_ConnectionDetail{
				auto("projects/p1/global/networks/default"),
				auto("projects/p1/global/networks/default"),
				{},
			}},
			{Connections: []*memorystorepb.Instance_ConnectionDetail{
				user("projects/host/global/networks/shared"),
				auto(""),
			}},
		}}
		assert.Equal(t, []string{
			"projects/p1/global/networks/default",
			"projects/host/global/networks/shared",
		}, memorystoreEndpointNetworks(inst))
	})
}

func TestMemorystoreNodeSize(t *testing.T) {
	whole, precise := memorystoreNodeSize(&memorystorepb.NodeConfig{SizeGb: 1.4})
	assert.Equal(t, int64(1), whole.Value)
	assert.InDelta(t, 1.4, precise.Value, 0.0001)

	whole, precise = memorystoreNodeSize(nil)
	assert.Equal(t, llx.NilData, whole)
	assert.Equal(t, llx.NilData, precise)
}
