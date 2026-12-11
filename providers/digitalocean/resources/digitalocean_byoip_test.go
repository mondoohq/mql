// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPartnerBGPArgs(t *testing.T) {
	// Synthetic: BGP peering in the API shape, auth key included; the live
	// account has no partner attachments.
	raw := `{"local_asn":64532,"local_router_ip":"169.254.0.1/29","peer_asn":133937,"peer_router_ip":"169.254.0.6/29","auth_key":"not-a-real-key"}`
	var b godo.BGP
	require.NoError(t, json.Unmarshal([]byte(raw), &b))

	args, err := partnerBGPArgs("pa-1", &b)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.partnerAttachment.bgpPeering/pa-1", args["__id"].Value)
	assert.Equal(t, int64(64532), args["localAsn"].Value)
	assert.Equal(t, "169.254.0.1/29", args["localRouterIp"].Value)
	assert.Equal(t, int64(133937), args["peerAsn"].Value)
	assert.Equal(t, "169.254.0.6/29", args["peerRouterIp"].Value)
	for k, v := range args {
		assert.NotContains(t, fmt.Sprint(v.Value), "not-a-real-key", "field %s must not carry the auth key", k)
	}

	args, err = partnerBGPArgs("pa-1", &godo.BGP{LocalASN: 64532})
	require.NoError(t, err)
	assert.Nil(t, args["peerAsn"].Value)
	assert.Nil(t, args["peerRouterIp"].Value)
}
