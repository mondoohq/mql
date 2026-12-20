// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"testing"
	"time"

	consulapi "github.com/hashicorp/consul/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPeeringID(t *testing.T) {
	assert.Equal(t, "462c45e8-018e-f19d-85eb-1fc1bcc2ef12", peeringID(&consulapi.Peering{ID: "462c45e8-018e-f19d-85eb-1fc1bcc2ef12", Name: "cluster-02"}))
	// Synthetic: a response without an identifier still yields distinct keys
	assert.NotEqual(t,
		peeringID(&consulapi.Peering{Name: "cluster-02", Partition: "default"}),
		peeringID(&consulapi.Peering{Name: "cluster-02", Partition: "edge"}))
}

func TestPeeringListDecode(t *testing.T) {
	// Synthetic: from https://developer.hashicorp.com/consul/api-docs/peering#list-all-peerings
	client := newRoutedClient(t, map[string]routedResponse{
		"/v1/peerings": {body: `[
		  {"ID":"462c45e8-018e-f19d-85eb-1fc1bcc2ef12","Name":"cluster-02","State":"ACTIVE",
		   "PeerID":"e83a315c-027e-bcb1-7c0c-a46650904a05","PeerServerName":"server.dc1.consul",
		   "PeerServerAddresses":["10.0.0.1:8300"],
		   "Remote":{"Partition":"default","Datacenter":"dc2"},
		   "StreamStatus":{"ImportedServices":["counting"],"ExportedServices":["dashboard"],
		                   "LastHeartbeat":"2022-12-14T23:23:28.159125Z"},
		   "CreateIndex":89,"ModifyIndex":89},
		  {"ID":"1460ada9-26d2-f30d-3359-2968aa7dc47d","Name":"cluster-03","State":"PENDING",
		   "Meta":{"env":"production"},"CreateIndex":109,"ModifyIndex":119}
		]`},
	})
	peerings, _, err := client.Peerings().List(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, peerings, 2)

	active := peerings[0]
	assert.Equal(t, consulapi.PeeringStateActive, active.State)
	assert.Equal(t, "dc2", active.Remote.Datacenter)
	assert.Equal(t, []string{"counting"}, active.StreamStatus.ImportedServices)
	require.NotNil(t, active.StreamStatus.LastHeartbeat)
	assert.Equal(t, time.Date(2022, 12, 14, 23, 23, 28, 159125000, time.UTC), active.StreamStatus.LastHeartbeat.UTC())

	pending := peerings[1]
	assert.Nil(t, pending.StreamStatus.LastHeartbeat, "a peering that never connected has no heartbeat")
	assert.Nil(t, pending.DeletedAt)
	assert.Equal(t, "production", pending.Meta["env"])
}
