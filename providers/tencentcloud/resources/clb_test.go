// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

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

func TestLoadBalancerArgsAttributes(t *testing.T) {
	// Synthetic: a load balancer with deletion protection and log delivery,
	// decoded from the JSON shape of clb/v20180317.LoadBalancer; no target
	// showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		return `{"TotalCount":2,"LoadBalancerSet":[
			{"LoadBalancerId":"lb-protected","LogSetId":"logset-example1","LogTopicId":"topic-example1","AttributeFlags":["WafFlag","DeleteProtect"]},
			{"LoadBalancerId":"lb-open","LogSetId":"","AttributeFlags":["WafFlag"]}],"RequestId":"r"}`
	})
	c, err := clb.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	lbs, err := fetchLoadBalancers(c)
	require.NoError(t, err)
	require.Len(t, lbs, 2)

	protected := loadBalancerArgs("ap-guangzhou", lbs[0])
	assert.Equal(t, true, protected["deleteProtectionEnabled"].Value)
	assert.Equal(t, []any{"WafFlag", "DeleteProtect"}, protected["attributeFlags"].Value)
	assert.Equal(t, "logset-example1", protected["logSetId"].Value)
	assert.Equal(t, "topic-example1", protected["logTopicId"].Value)

	open := loadBalancerArgs("ap-guangzhou", lbs[1])
	assert.Equal(t, false, open["deleteProtectionEnabled"].Value)
	// An empty or absent log ID is null, not an empty string.
	assert.Nil(t, open["logSetId"].Value)
	assert.Nil(t, open["logTopicId"].Value)

	// Synthetic: a record without the attribute flag list says nothing about
	// deletion protection, so the field is null rather than false.
	bare := loadBalancerArgs("ap-guangzhou", &clb.LoadBalancer{LoadBalancerId: strPtr("lb-bare")})
	assert.Nil(t, bare["deleteProtectionEnabled"].Value)
	assert.Equal(t, []any{}, bare["attributeFlags"].Value)
}

// clbListenersFixture decodes a DescribeListeners response through the SDK,
// so the JSON names of every field read are exercised.
func clbListenersFixture(t *testing.T, body string) []*clb.Listener {
	t.Helper()
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeListeners", action)
		return body
	})
	c, err := clb.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	listeners, err := fetchListeners(c, "lb-example1")
	require.NoError(t, err)
	return listeners
}

func TestListenerArgsSettings(t *testing.T) {
	// Synthetic: listener shapes from clb/v20180317.Listener, CertificateOutput
	// and HealthCheck: a mutual TLS listener with two server certificates, a
	// TCP listener with its switches off, and a listener that reports none of
	// the optional settings; no target showed this.
	listeners := clbListenersFixture(t, `{"TotalCount":3,"Listeners":[
		{"ListenerId":"lbl-mutual","Protocol":"HTTPS","Port":443,"SniSwitch":0,"KeepaliveEnable":1,"Scheduler":"WRR","TargetType":"NODE",
		 "HealthCheck":{"HealthSwitch":1},
		 "Certificate":{"SSLMode":"MUTUAL","SSLVerifyClient":"OPTIONAL","CertId":"cert-rsa","CertCaId":"cert-ca","ExtCertIds":["cert-ecc","cert-rsa",""]}},
		{"ListenerId":"lbl-tcp","Protocol":"TCP","Port":22,"KeepaliveEnable":0,"Scheduler":"LEAST_CONN","IdleConnectTimeout":900,
		 "DeregisterTargetRst":false,"HealthCheck":{"HealthSwitch":0},"Certificate":null},
		{"ListenerId":"lbl-bare","Protocol":"UDP","Port":53,"HealthCheck":{}}],"RequestId":"r"}`)
	require.Len(t, listeners, 3)

	mutual := listenerArgs(listeners[0])
	assert.Equal(t, true, mutual["mutualTlsEnabled"].Value)
	assert.Equal(t, "OPTIONAL", mutual["sslVerifyClient"].Value)
	assert.Equal(t, []any{"cert-rsa", "cert-ecc"}, mutual["certificateIds"].Value)
	assert.Equal(t, "cert-ca", mutual["clientCaCertificateId"].Value)
	assert.Equal(t, true, mutual["healthCheckEnabled"].Value)
	assert.Equal(t, true, mutual["keepaliveEnabled"].Value)
	assert.Equal(t, "WRR", mutual["scheduler"].Value)
	assert.Equal(t, "NODE", mutual["targetType"].Value)
	assert.Nil(t, mutual["idleConnectTimeoutSeconds"].Value)
	assert.Nil(t, mutual["deregisterTargetResetEnabled"].Value)

	tcp := listenerArgs(listeners[1])
	assert.Nil(t, tcp["mutualTlsEnabled"].Value)
	assert.Nil(t, tcp["sslVerifyClient"].Value)
	assert.Equal(t, []any{}, tcp["certificateIds"].Value)
	assert.Nil(t, tcp["clientCaCertificateId"].Value)
	assert.Equal(t, false, tcp["healthCheckEnabled"].Value)
	assert.Equal(t, false, tcp["keepaliveEnabled"].Value)
	assert.Equal(t, "LEAST_CONN", tcp["scheduler"].Value)
	assert.Equal(t, int64(900), tcp["idleConnectTimeoutSeconds"].Value)
	assert.Equal(t, false, tcp["deregisterTargetResetEnabled"].Value)

	// A switch the API does not report is null, never false.
	bare := listenerArgs(listeners[2])
	assert.Nil(t, bare["healthCheckEnabled"].Value)
	assert.Nil(t, bare["keepaliveEnabled"].Value)
	assert.Nil(t, bare["scheduler"].Value)
	assert.Nil(t, bare["targetType"].Value)
}

func TestListenerRuleArgs(t *testing.T) {
	// Synthetic: forwarding rule shapes from clb/v20180317.RuleOutput and
	// RewriteTarget: an HTTP rule that redirects to an HTTPS rule, the HTTPS
	// rule with its own certificate, and a rule that reports nothing
	// optional; no target showed this.
	listeners := clbListenersFixture(t, `{"TotalCount":2,"Listeners":[
		{"ListenerId":"lbl-http","Protocol":"HTTP","Port":80,"Rules":[
			{"LocationId":"loc-http","Domain":"www.example.com","Url":"/","ListenerId":"lbl-http","DefaultServer":true,"Http2":false,
			 "ForwardType":"HTTP","HealthCheck":{"HealthSwitch":0},"CreateTime":"2024-01-01 08:00:00",
			 "RewriteTarget":{"TargetListenerId":"lbl-https","TargetLocationId":"loc-https","RewriteCode":301,"TakeUrl":true,"RewriteType":"Manual"}},
			{"LocationId":"loc-bare","RewriteTarget":{"TargetListenerId":null,"TargetLocationId":null,"RewriteCode":0,"RewriteType":""}}]},
		{"ListenerId":"lbl-https","Protocol":"HTTPS","Port":443,"SniSwitch":1,"Rules":[
			{"LocationId":"loc-https","Domain":"www.example.com","Domains":["www.example.com","example.com"],"Url":"/","Http2":true,
			 "QuicStatus":"QUIC_ACTIVE","ForwardType":"HTTPS","Scheduler":"IP_HASH","TargetType":"TARGETGROUP","HealthCheck":{"HealthSwitch":1},
			 "Certificate":{"SSLMode":"UNIDIRECTIONAL","CertId":"cert-www","CertCaId":""}}]}],"RequestId":"r"}`)
	require.Len(t, listeners, 2)
	require.Len(t, listeners[0].Rules, 2)
	require.Len(t, listeners[1].Rules, 1)

	plain := listenerRuleArgs("ap-guangzhou/lb-example1/lbl-http", listeners[0].Rules[0])
	assert.Equal(t, "tencentcloud.clb.listener.rule/ap-guangzhou/lb-example1/lbl-http/loc-http", plain["__id"].Value)
	assert.Equal(t, "loc-http", plain["locationId"].Value)
	assert.Equal(t, "www.example.com", plain["domain"].Value)
	assert.Equal(t, "/", plain["url"].Value)
	assert.Equal(t, true, plain["isDefault"].Value)
	assert.Equal(t, false, plain["http2Enabled"].Value)
	assert.Equal(t, "HTTP", plain["forwardType"].Value)
	assert.Equal(t, false, plain["healthCheckEnabled"].Value)
	assert.Equal(t, int64(301), plain["redirectCode"].Value)
	assert.Equal(t, "Manual", plain["redirectType"].Value)
	// 08:00 China Standard Time is midnight UTC.
	assert.Equal(t, "2024-01-01T00:00:00Z", plain["createdAt"].Value.(*time.Time).Format(time.RFC3339))
	assert.Nil(t, plain["sslMode"].Value)
	assert.Nil(t, plain["mutualTlsEnabled"].Value)
	assert.Nil(t, plain["quicEnabled"].Value)
	listenerID, locationID := clbRedirectTarget(listeners[0].Rules[0].RewriteTarget)
	assert.Equal(t, "lbl-https", listenerID)
	assert.Equal(t, "loc-https", locationID)

	// A redirect block without a target rule is no redirect: the code and
	// the type it carries are not reported.
	bare := listenerRuleArgs("ap-guangzhou/lb-example1/lbl-http", listeners[0].Rules[1])
	assert.Nil(t, bare["redirectCode"].Value)
	assert.Nil(t, bare["redirectType"].Value)
	assert.Nil(t, bare["domain"].Value)
	assert.Nil(t, bare["isDefault"].Value)
	assert.Nil(t, bare["http2Enabled"].Value)
	assert.Nil(t, bare["healthCheckEnabled"].Value)
	assert.Nil(t, bare["createdAt"].Value)
	_, locationID = clbRedirectTarget(listeners[0].Rules[1].RewriteTarget)
	assert.Equal(t, "", locationID)

	secure := listenerRuleArgs("ap-guangzhou/lb-example1/lbl-https", listeners[1].Rules[0])
	assert.Equal(t, []any{"www.example.com", "example.com"}, secure["domains"].Value)
	assert.Equal(t, true, secure["http2Enabled"].Value)
	assert.Equal(t, true, secure["quicEnabled"].Value)
	assert.Equal(t, "HTTPS", secure["forwardType"].Value)
	assert.Equal(t, "IP_HASH", secure["scheduler"].Value)
	assert.Equal(t, "TARGETGROUP", secure["targetType"].Value)
	assert.Equal(t, true, secure["healthCheckEnabled"].Value)
	assert.Equal(t, "UNIDIRECTIONAL", secure["sslMode"].Value)
	assert.Equal(t, false, secure["mutualTlsEnabled"].Value)
	assert.Equal(t, []any{"cert-www"}, secure["certificateIds"].Value)
	assert.Nil(t, secure["clientCaCertificateId"].Value)
	assert.Nil(t, secure["redirectCode"].Value)
}

func TestClbMutualTLS(t *testing.T) {
	// Synthetic: the two documented modes, a mode the SDK does not document,
	// an empty mode, and no certificate block.
	assert.Equal(t, true, *clbMutualTLS(&clb.CertificateOutput{SSLMode: strPtr("MUTUAL")}))
	assert.Equal(t, false, *clbMutualTLS(&clb.CertificateOutput{SSLMode: strPtr("UNIDIRECTIONAL")}))
	assert.Nil(t, clbMutualTLS(&clb.CertificateOutput{SSLMode: strPtr("OTHER")}))
	assert.Nil(t, clbMutualTLS(&clb.CertificateOutput{}))
	assert.Nil(t, clbMutualTLS(nil))
}

func TestClbSwitch(t *testing.T) {
	// Synthetic: on, off, a number outside the documented 0 and 1, and a
	// switch the API does not report.
	zero, one, two := int64(0), int64(1), int64(2)
	assert.Equal(t, true, *clbSwitch(&one))
	assert.Equal(t, false, *clbSwitch(&zero))
	assert.Nil(t, clbSwitch(&two))
	assert.Nil(t, clbSwitch(nil))
	assert.Nil(t, clbHealthCheckEnabled(nil))
}

func TestClbQuicEnabled(t *testing.T) {
	// Synthetic: the two documented statuses, an undocumented one, and none.
	assert.Equal(t, true, *clbQuicEnabled(strPtr("QUIC_ACTIVE")))
	assert.Equal(t, false, *clbQuicEnabled(strPtr("QUIC_INACTIVE")))
	assert.Nil(t, clbQuicEnabled(strPtr("QUIC_PENDING")))
	assert.Nil(t, clbQuicEnabled(nil))
}

func TestClbCertificateIDs(t *testing.T) {
	// Synthetic: additional certificates without a first one, nil entries,
	// and no certificate block.
	assert.Equal(t, []string{"cert-a", "cert-b"},
		clbCertificateIDs(&clb.CertificateOutput{ExtCertIds: []*string{nil, strPtr("cert-a"), strPtr("cert-b"), strPtr("cert-a")}}))
	assert.Empty(t, clbCertificateIDs(&clb.CertificateOutput{CertId: strPtr("")}))
	assert.Empty(t, clbCertificateIDs(nil))
}

func TestClbRedirectListenerMatches(t *testing.T) {
	// Synthetic: a redirect that names its target listener is looked up in
	// that listener only; one that names none is looked up in every listener.
	assert.True(t, clbRedirectListenerMatches("lbl-https", "lbl-https"))
	assert.False(t, clbRedirectListenerMatches("lbl-https", "lbl-http"))
	assert.True(t, clbRedirectListenerMatches("", "lbl-http"))
	listenerID, locationID := clbRedirectTarget(nil)
	assert.Equal(t, "", listenerID+locationID)
}
