// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	clb "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/clb/v20180317"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
)

func TestFetchLoadBalancersAndListeners(t *testing.T) {
	// Synthetic: LoadBalancer and Listener shapes from the SDK models
	// clb/v20180317.LoadBalancer and Listener (tencentcloud-sdk-go v1.3.234):
	// a public load balancer that lets backends skip its security groups and
	// has no access logs, with an HTTPS listener.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		switch action {
		case "DescribeLoadBalancers":
			return `{"TotalCount":1,"LoadBalancerSet":[{"LoadBalancerId":"lb-example1","LoadBalancerName":"web","LoadBalancerType":"OPEN",
				"LoadBalancerVips":["203.0.113.20"],"Status":1,"VpcId":"vpc-example1","SecureGroups":["sg-web"],"LoadBalancerPassToTarget":true,
				"LogSetId":"","LogTopicId":"","AddressIPVersion":"ipv4","CreateTime":"2024-01-01 00:00:00","Tags":[{"TagKey":"env","TagValue":"prod"}]}],
				"RequestId":"r"}`
		case "DescribeListeners":
			assert.Equal(t, "lb-example1", params["LoadBalancerId"])
			return `{"TotalCount":2,"Listeners":[
				{"ListenerId":"lbl-https","ListenerName":"https","Protocol":"HTTPS","Port":443,"SniSwitch":0,
				 "Certificate":{"SSLMode":"UNIDIRECTIONAL","CertId":"9Bpk7XOu"},"CreateTime":"2024-01-01 00:00:00"},
				{"ListenerId":"lbl-http","Protocol":"HTTP","Port":80}],"RequestId":"r"}`
		}
		t.Fatalf("unexpected action %s", action)
		return ""
	})
	c, err := clb.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)

	lbs, err := fetchLoadBalancers(c)
	require.NoError(t, err)
	require.Len(t, lbs, 1)
	args := loadBalancerArgs("ap-guangzhou", lbs[0])
	assert.Equal(t, true, args["public"].Value)
	assert.Equal(t, true, args["passToTarget"].Value)
	assert.Equal(t, false, args["loggingEnabled"].Value)
	assert.Equal(t, []any{"203.0.113.20"}, args["vips"].Value)

	listeners, err := fetchListeners(c, "lb-example1")
	require.NoError(t, err)
	require.Len(t, listeners, 2)
	https := listenerArgs(listeners[0])
	assert.Equal(t, "UNIDIRECTIONAL", https["sslMode"].Value)
	assert.Equal(t, int64(443), https["port"].Value)
	plain := listenerArgs(listeners[1])
	assert.Equal(t, "", plain["sslMode"].Value)
	assert.Equal(t, false, plain["sniEnabled"].Value)
}

func TestLoadBalancerArgsInternal(t *testing.T) {
	// Synthetic: an internal load balancer without tags; no target showed this.
	internal := loadBalancerArgs("ap-guangzhou", &clb.LoadBalancer{
		LoadBalancerId: strPtr("lb-int"), LoadBalancerType: strPtr("INTERNAL"),
		LogSetId: strPtr("ls-1"), LogTopicId: strPtr("lt-1"),
	})
	assert.Equal(t, false, internal["public"].Value)
	assert.Equal(t, true, internal["loggingEnabled"].Value)
}

func TestClbStatus(t *testing.T) {
	// Synthetic: the documented codes, an undocumented one, and none.
	zero, one, seven := uint64(0), uint64(1), uint64(7)
	assert.Equal(t, "creating", clbStatus(&zero))
	assert.Equal(t, "running", clbStatus(&one))
	assert.Equal(t, "7", clbStatus(&seven))
	assert.Equal(t, "", clbStatus(nil))
}
