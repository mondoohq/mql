// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/aiven/go-client-codegen/handler/vpc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestPeeringArgsIdentity(t *testing.T) {
	// Synthetic: from https://api.aiven.io/doc/#tag/Project/operation/VpcGet.
	// Two connections to the same AWS account but different VPCs, and one
	// pending connection that has no cloud-side ID yet.
	var pcs []vpc.PeeringConnectionOut
	require.NoError(t, json.Unmarshal([]byte(`[
		{"peer_cloud_account":"123456789012","peer_vpc":"vpc-aaa","peer_region":"eu-central-1","state":"ACTIVE",
		 "peering_connection_id":"pcx-1","user_peer_network_cidrs":["10.2.0.0/16"],"vpc_peering_connection_type":"aws-vpc-peering-connection",
		 "state_info":{"message":"ok"}},
		{"peer_cloud_account":"123456789012","peer_vpc":"vpc-bbb","peer_region":"eu-central-1","state":"PENDING_PEER"},
		{"peer_cloud_account":"my-gcp-project","peer_vpc":"default","state":"ACTIVE"}]`), &pcs))

	a := peeringArgs("prod/vpc-1", &pcs[0])
	b := peeringArgs("prod/vpc-1", &pcs[1])
	c := peeringArgs("prod/vpc-1", &pcs[2])
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	assert.Equal(t, "pcx-1", a["id"].Value)
	assert.Equal(t, "", b["id"].Value)
	assert.Equal(t, []any{"10.2.0.0/16"}, a["userPeerNetworkCidrs"].Value)
	assert.Equal(t, map[string]any{"message": "ok"}, a["stateInfo"].Value)
	// GCP peerings have no region; it reads as empty, and a missing
	// state_info reads as an empty dict.
	assert.Equal(t, "", c["peerRegion"].Value)
	assert.Equal(t, map[string]any{}, c["stateInfo"].Value)
}

func TestProjectVpcsEventsAndBillingGroup(t *testing.T) {
	api, runtime := newFakeAPI(t, map[string]route{
		"/v1/project": {body: `{"projects":[{"project_name":"prod","organization_id":"org1","billing_group_id":"bg1","billing_group_name":"Main"}]}`},
		// Synthetic: from https://api.aiven.io/doc/#tag/Project/operation/VpcList and VpcGet
		"/v1/project/prod/vpcs":       {body: `{"vpcs":[{"project_vpc_id":"vpc-1","cloud_name":"aws-eu-central-1","network_cidr":"10.1.0.0/24","state":"ACTIVE"}]}`},
		"/v1/project/prod/vpcs/vpc-1": {body: `{"project_vpc_id":"vpc-1","peering_connections":[{"peer_cloud_account":"123456789012","peer_vpc":"vpc-aaa","state":"ACTIVE"}]}`},
		// Synthetic: from https://api.aiven.io/doc/#tag/Project/operation/ProjectGetEventLogs
		"/v1/project/prod/events": {body: `{"events":[{"id":"e1","actor":"alice@example.com","event_type":"service_create","event_desc":"Created service pg-main","service_name":"pg-main","time":"2026-12-01T10:00:00Z"}]}`},
		// Synthetic: from https://api.aiven.io/doc/#tag/Service/operation/ServiceList
		"/v1/project/prod/service": {body: `{"services":[{"service_name":"pg-main","service_type":"pg"}]}`},
		// Synthetic: from https://api.aiven.io/doc/#tag/BillingGroup/operation/BillingGroupGet
		"/v1/billing-group/bg1": {body: `{"billing_group":{"billing_group_id":"bg1","billing_group_name":"Main","billing_currency":"EUR","payment_method":"card","billing_type":"card","create_time":"2024-06-01T00:00:00Z"}}`},
	})
	p, err := projectByName(runtime, "prod")
	require.NoError(t, err)

	vpcs, err := p.vpcs()
	require.NoError(t, err)
	require.Len(t, vpcs, 1)
	pcs, err := vpcs[0].(*mqlAivenProjectVpc).peeringConnections()
	require.NoError(t, err)
	require.Len(t, pcs, 1)
	assert.Equal(t, "vpc-aaa", pcs[0].(*mqlAivenProjectVpcPeeringConnection).PeerVpc.Data)

	events, err := p.events()
	require.NoError(t, err)
	require.Len(t, events, 1)
	e := events[0].(*mqlAivenProjectEvent)
	assert.Equal(t, "service_create", e.Type.Data)
	assert.Equal(t, 2026, e.CreatedAt.Data.Year())
	svc, err := e.service()
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.Equal(t, "pg-main", svc.Name.Data)

	bg, err := p.billingGroup()
	require.NoError(t, err)
	assert.Equal(t, "Main", bg.Name.Data)
	cur, err := bg.billingCurrency()
	require.NoError(t, err)
	assert.Equal(t, "EUR", cur)
	pm, err := bg.paymentMethod()
	require.NoError(t, err)
	assert.Equal(t, "card", pm)
	created, err := bg.createdAt()
	require.NoError(t, err)
	assert.Equal(t, 2024, created.Year())
	assert.Equal(t, 1, api.hitCount("/v1/billing-group/bg1"))
}

// Synthetic: an event naming a service that no longer exists; no live
// account showed this.
func TestProjectEventDeletedServiceIsNull(t *testing.T) {
	_, runtime := newFakeAPI(t, map[string]route{
		"/v1/project":              {body: `{"projects":[{"project_name":"prod"}]}`},
		"/v1/project/prod/events":  {body: `{"events":[{"id":"e1","event_type":"service_delete","service_name":"gone","time":"2026-12-01T10:00:00Z"}]}`},
		"/v1/project/prod/service": {body: `{"services":[]}`},
	})
	p, err := projectByName(runtime, "prod")
	require.NoError(t, err)
	events, err := p.events()
	require.NoError(t, err)
	require.Len(t, events, 1)
	e := events[0].(*mqlAivenProjectEvent)
	svc, err := e.service()
	require.NoError(t, err)
	assert.Nil(t, svc)
	assert.True(t, e.Service.IsNull())
	assert.Equal(t, "gone", e.ServiceName.Data, "the name outlives the service")
}

// Synthetic: two projects from
// https://api.aiven.io/doc/#tag/Project/operation/ProjectList; no live
// account showed this.
func TestInitAivenProject(t *testing.T) {
	_, runtime := newFakeAPI(t, map[string]route{
		"/v1/project": {body: `{"projects":[{"project_name":"prod","default_cloud":"aws-eu-central-1"},{"project_name":"stage"}]}`},
	})

	_, res, err := initAivenProject(runtime, map[string]*llx.RawData{"name": llx.StringData("prod")})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "aws-eu-central-1", res.(*mqlAivenProject).DefaultCloud.Data)

	_, res, err = initAivenProject(runtime, map[string]*llx.RawData{"name": llx.StringData("nope")})
	require.Error(t, err)
	assert.Nil(t, res)

	_, _, err = initAivenProject(runtime, map[string]*llx.RawData{})
	require.Error(t, err)
}
