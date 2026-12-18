// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNodeBalancers(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-node-balancers
		"/nodebalancers": page(`{"id":12345,"label":"balancer12345","region":"us-east","hostname":"192.0.2.1.ip.linodeusercontent.com","ipv4":"203.0.113.1","ipv6":null,"client_conn_throttle":0,"type":"common","tags":["example tag"],"created":"2018-01-01T00:01:01","updated":"2018-03-01T00:01:01","transfer":{"in":28.91,"out":3.91,"total":32.82}}`),
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-node-balancer-configs
		"/nodebalancers/12345/configs": page(`{"id":4567,"port":443,"protocol":"https","proxy_protocol":"none","algorithm":"roundrobin","stickiness":"http_cookie","check":"http_body","check_interval":90,"check_timeout":10,"check_attempts":3,"check_path":"/test","check_body":"it works","check_passive":true,"cipher_suite":"recommended","nodebalancer_id":12345,"ssl_commonname":"www.example.com","ssl_fingerprint":"00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13","ssl_cert":"<REDACTED>","ssl_key":"<REDACTED>","nodes_status":{"up":4,"down":0}}`),
		"/networking/firewalls":        page(`{"id":9,"label":"nb-fw","status":"enabled","rules":{"inbound_policy":"DROP","outbound_policy":"ACCEPT"},"entities":[{"id":12345,"label":"balancer12345","type":"nodebalancer","url":"/v4/nodebalancers/12345","parent_entity":null}]}`),
	})
	list := r.GetNodeBalancers()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	nb := list.Data[0].(*mqlLinodeNodeBalancer)
	assert.Equal(t, "balancer12345", nb.Label.Data)
	assert.Equal(t, "203.0.113.1", nb.Ipv4.Data)
	assert.True(t, nb.Ipv6.IsNull())
	assert.Equal(t, "common", nb.Type.Data)

	cfgs := nb.GetConfigs()
	require.NoError(t, cfgs.Error)
	require.Len(t, cfgs.Data, 1)
	c := cfgs.Data[0].(*mqlLinodeNodeBalancerConfig)
	assert.Equal(t, int64(443), c.Port.Data)
	assert.Equal(t, "https", c.Protocol.Data)
	assert.Equal(t, "recommended", c.CipherSuite.Data)
	assert.Equal(t, "www.example.com", c.SslCommonName.Data)
	assert.Equal(t, int64(4), c.NodesUp.Data)
	assert.Equal(t, int64(0), c.NodesDown.Data)
	cid, err := c.id()
	require.NoError(t, err)
	assert.Equal(t, "linode.nodeBalancer/12345/config/4567", cid)
	assert.Equal(t, c.MqlID(), cid, "id() matches the cache id the config was created with")

	fws := nb.GetFirewalls()
	require.NoError(t, fws.Error)
	require.Len(t, fws.Data, 1)
	assert.Equal(t, int64(9), fws.Data[0].(*mqlLinodeFirewall).Id.Data)
}
