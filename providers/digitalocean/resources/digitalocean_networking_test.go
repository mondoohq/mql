// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNatGatewayAttachmentArgs(t *testing.T) {
	// Synthetic: one VPC a gateway serves, in the API shape; the live
	// account has no NAT gateways.
	raw := `{"vpc_uuid":"11111111-2222-4333-8444-555555555555","subnet_uuid":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","gateway_ip":"10.100.0.111","default_gateway":true}`
	var v godo.IngressVPC
	require.NoError(t, json.Unmarshal([]byte(raw), &v))

	args, err := natGatewayAttachmentArgs("nat-1", &v)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.vpcNatGateway.attachment/nat-1/11111111-2222-4333-8444-555555555555", args["__id"].Value)
	assert.Equal(t, "10.100.0.111", args["gatewayIp"].Value)
	assert.Equal(t, true, args["defaultGateway"].Value)

	v = godo.IngressVPC{}
	require.NoError(t, json.Unmarshal([]byte(`{"vpc_uuid":"vpc-2"}`), &v))
	args, err = natGatewayAttachmentArgs("nat-1", &v)
	require.NoError(t, err)
	assert.Nil(t, args["gatewayIp"].Value)
	assert.Equal(t, false, args["defaultGateway"].Value)

	_, err = natGatewayAttachmentArgs("nat-1", &godo.IngressVPC{})
	assert.Error(t, err, "an attachment without a VPC has no stable key")
}
