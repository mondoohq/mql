// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing"
	elbv1types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing/types"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

// TestTargetGroupBackendTypeShortCircuit verifies that lambdaTargets and
// ipTargets return an empty list (without calling DescribeTargetHealth) for
// target groups whose target type doesn't match, so an instance-type target
// group reports no Lambda or IP backends.
func TestTargetGroupBackendTypeShortCircuit(t *testing.T) {
	t.Run("lambdaTargets empty for instance-type target group", func(t *testing.T) {
		tg := &mqlAwsElbTargetgroup{}
		tg.targetGroup = elbtypes.TargetGroup{TargetType: elbtypes.TargetTypeEnumInstance}
		result, err := tg.lambdaTargets()
		require.NoError(t, err)
		assert.Empty(t, result)
	})

	t.Run("ipTargets empty for instance-type target group", func(t *testing.T) {
		tg := &mqlAwsElbTargetgroup{}
		tg.targetGroup = elbtypes.TargetGroup{TargetType: elbtypes.TargetTypeEnumInstance}
		result, err := tg.ipTargets()
		require.NoError(t, err)
		assert.Empty(t, result)
	})

	t.Run("ipTargets empty for lambda-type target group", func(t *testing.T) {
		tg := &mqlAwsElbTargetgroup{}
		tg.targetGroup = elbtypes.TargetGroup{TargetType: elbtypes.TargetTypeEnumLambda}
		result, err := tg.ipTargets()
		require.NoError(t, err)
		assert.Empty(t, result)
	})
}

// TestListenerForwardTargetGroupsNoForwardAction verifies that a listener whose
// default action does not forward (no target group ARNs) resolves to an empty
// list without touching the parent load balancer.
func TestListenerForwardTargetGroupsNoForwardAction(t *testing.T) {
	listener := &mqlAwsElbListener{}
	// defaultActionsCache is nil (e.g. a redirect or fixed-response default action)
	result, err := listener.forwardTargetGroups()
	require.NoError(t, err)
	assert.Empty(t, result)
}

// TestIsV1LoadBalancerArn guards the classic-vs-v2 dispatch. A substring match
// on "classic" also caught ALB/NLB ARNs whose *name* contains it, sending them
// to the v1 API: listeners() then returned an empty list and enforcesTls()
// passed vacuously on an unencrypted ALB.
func TestIsV1LoadBalancerArn(t *testing.T) {
	tests := []struct {
		name string
		arn  string
		want bool
	}{
		{"classic", "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/classic/my-elb", true},
		{"alb named classic-migration", "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/classic-migration-alb/50dc", false},
		{"alb named prod-classic-api", "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/prod-classic-api/abc", false},
		{"nlb", "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/net/my-nlb/abc", false},
		{"gwlb", "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/gwy/my-gwlb/abc", false},
		{"not an arn", "my-elb", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isV1LoadBalancerArn(tt.arn))
		})
	}
}

// TestCrossZoneEnabledFromV2Attrs verifies that the cross-zone attribute is
// read by exact key and only the literal "true" counts as enabled. The
// attribute is absent on load balancer types that do not carry the setting,
// which must read as disabled rather than as an error.
func TestCrossZoneEnabledFromV2Attrs(t *testing.T) {
	key := "load_balancing.cross_zone.enabled"
	other := "deletion_protection.enabled"

	t.Run("enabled", func(t *testing.T) {
		assert.True(t, crossZoneEnabledFromV2Attrs([]elbtypes.LoadBalancerAttribute{
			{Key: &key, Value: aws.String("true")},
		}))
	})

	t.Run("disabled", func(t *testing.T) {
		assert.False(t, crossZoneEnabledFromV2Attrs([]elbtypes.LoadBalancerAttribute{
			{Key: &key, Value: aws.String("false")},
		}))
	})

	t.Run("attribute absent reads as disabled", func(t *testing.T) {
		assert.False(t, crossZoneEnabledFromV2Attrs([]elbtypes.LoadBalancerAttribute{
			{Key: &other, Value: aws.String("true")},
		}))
	})

	t.Run("does not match on a different key carrying true", func(t *testing.T) {
		prefixed := "routing." + key
		assert.False(t, crossZoneEnabledFromV2Attrs([]elbtypes.LoadBalancerAttribute{
			{Key: &prefixed, Value: aws.String("true")},
		}))
	})

	t.Run("nil value reads as disabled", func(t *testing.T) {
		assert.False(t, crossZoneEnabledFromV2Attrs([]elbtypes.LoadBalancerAttribute{
			{Key: &key, Value: nil},
		}))
	})

	t.Run("nil key is skipped, later match still wins", func(t *testing.T) {
		assert.True(t, crossZoneEnabledFromV2Attrs([]elbtypes.LoadBalancerAttribute{
			{Key: nil, Value: aws.String("false")},
			{Key: &key, Value: aws.String("true")},
		}))
	})

	t.Run("empty and nil attribute lists read as disabled", func(t *testing.T) {
		assert.False(t, crossZoneEnabledFromV2Attrs([]elbtypes.LoadBalancerAttribute{}))
		assert.False(t, crossZoneEnabledFromV2Attrs(nil))
	})
}

// Synthetic: mutual TLS identity filters on a verify-mode listener; no target showed this.
func TestNewMqlElbMutualAuthenticationIdentityFilters(t *testing.T) {
	listenerArn := "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/net/nlb/abc/def"

	t.Run("each filter keeps its own values", func(t *testing.T) {
		raw, err := newMqlElbMutualAuthentication(testRuntime(), listenerArn, &elbtypes.MutualAuthenticationAttributes{
			Mode: aws.String("verify"),
			ClientCertificateIdentityFilters: []elbtypes.ClientCertificateIdentityFilter{
				{Action: "accept", Field: "subject-cn", MatchType: "exact", Value: aws.String("svc-a")},
				{Action: "accept", Field: "san-uri", MatchType: "prefix", Value: aws.String("spiffe://example.com/")},
			},
		})
		require.NoError(t, err)
		ma := raw.Value.(*mqlAwsElbMutualAuthentication)
		filters := ma.ClientCertificateIdentityFilters.Data
		require.Len(t, filters, 2)
		first := filters[0].(*mqlAwsElbMutualAuthenticationIdentityFilter)
		second := filters[1].(*mqlAwsElbMutualAuthenticationIdentityFilter)
		// Equal keys would hand back the first filter's cached values for the second.
		assert.NotEqual(t, first.__id, second.__id)
		assert.Equal(t, "subject-cn", first.Field.Data)
		assert.Equal(t, "exact", first.MatchType.Data)
		assert.Equal(t, "svc-a", first.Value.Data)
		assert.Equal(t, "san-uri", second.Field.Data)
		assert.Equal(t, "prefix", second.MatchType.Data)
		assert.Equal(t, "spiffe://example.com/", second.Value.Data)
		assert.Equal(t, "accept", second.Action.Data)
	})

	t.Run("no filters is an empty list", func(t *testing.T) {
		raw, err := newMqlElbMutualAuthentication(testRuntime(), listenerArn+"2", &elbtypes.MutualAuthenticationAttributes{Mode: aws.String("off")})
		require.NoError(t, err)
		ma := raw.Value.(*mqlAwsElbMutualAuthentication)
		assert.Empty(t, ma.ClientCertificateIdentityFilters.Data)
	})
}

// loadClassicSslPolicies reads an `aws elb describe-load-balancer-policies`
// dump into the SDK types.
func loadClassicSslPolicies(t *testing.T, path string) map[string]elbv1types.PolicyDescription {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var out struct {
		PolicyDescriptions []elbv1types.PolicyDescription
	}
	require.NoError(t, json.Unmarshal(raw, &out))
	res := map[string]elbv1types.PolicyDescription{}
	for _, p := range out.PolicyDescriptions {
		res[aws.ToString(p.PolicyName)] = p
	}
	return res
}

func TestParseClassicSslNegotiationPolicy(t *testing.T) {
	// Measured: us-east-1, `aws elb describe-load-balancer-policies --policy-names
	// ELBSecurityPolicy-2016-08 ELBSecurityPolicy-TLS-1-2-2017-01`, 2026-12-03.
	// Expected values are the attributes set to "true" in that dump, listed by jq.
	policies := loadClassicSslPolicies(t, "testdata/elb_classic_predefined_ssl_policies.json")

	t.Run("ELBSecurityPolicy-2016-08", func(t *testing.T) {
		p, ok := policies["ELBSecurityPolicy-2016-08"]
		require.True(t, ok)
		require.Len(t, p.PolicyAttributeDescriptions, 93)
		got := parseClassicSslNegotiationPolicy(p.PolicyAttributeDescriptions)
		assert.Nil(t, got.referenceSecurityPolicy)
		assert.Equal(t, []any{"TLSv1", "TLSv1.1", "TLSv1.2"}, got.sslProtocols)
		assert.True(t, got.serverDefinedCipherOrder)
		assert.Equal(t, []any{
			"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
			"ECDHE-ECDSA-AES128-SHA256", "ECDHE-RSA-AES128-SHA256",
			"ECDHE-ECDSA-AES128-SHA", "ECDHE-RSA-AES128-SHA",
			"ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
			"ECDHE-ECDSA-AES256-SHA384", "ECDHE-RSA-AES256-SHA384",
			"ECDHE-RSA-AES256-SHA", "ECDHE-ECDSA-AES256-SHA",
			"AES128-GCM-SHA256", "AES128-SHA256", "AES128-SHA",
			"AES256-GCM-SHA384", "AES256-SHA256", "AES256-SHA",
		}, got.ciphers)
	})

	t.Run("ELBSecurityPolicy-TLS-1-2-2017-01", func(t *testing.T) {
		p, ok := policies["ELBSecurityPolicy-TLS-1-2-2017-01"]
		require.True(t, ok)
		got := parseClassicSslNegotiationPolicy(p.PolicyAttributeDescriptions)
		assert.Equal(t, []any{"TLSv1.2"}, got.sslProtocols)
		assert.True(t, got.serverDefinedCipherOrder)
		assert.Equal(t, []any{
			"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
			"ECDHE-ECDSA-AES128-SHA256", "ECDHE-RSA-AES128-SHA256",
			"ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
			"ECDHE-ECDSA-AES256-SHA384", "ECDHE-RSA-AES256-SHA384",
			"AES128-GCM-SHA256", "AES128-SHA256", "AES256-GCM-SHA384", "AES256-SHA256",
		}, got.ciphers)
	})

	// Measured: us-east-1 classic load balancer, `aws elb
	// describe-load-balancer-policies --load-balancer-name <lb>`, 2026-12-03,
	// after creating mqlv-tls10 (explicit attributes) and mqlv-tls12 (from
	// ELBSecurityPolicy-TLS-1-2-2017-01). The live scan of that load balancer
	// returned the values asserted here.
	lbPolicies := loadClassicSslPolicies(t, "testdata/elb_classic_load_balancer_ssl_policies.json")

	t.Run("custom policy with TLS 1.0 and client cipher order", func(t *testing.T) {
		p, ok := lbPolicies["mqlv-tls10"]
		require.True(t, ok)
		got := parseClassicSslNegotiationPolicy(p.PolicyAttributeDescriptions)
		assert.Nil(t, got.referenceSecurityPolicy)
		assert.Equal(t, []any{"TLSv1", "TLSv1.2"}, got.sslProtocols)
		assert.Equal(t, []any{"ECDHE-RSA-AES128-GCM-SHA256", "AES128-SHA"}, got.ciphers)
		assert.False(t, got.serverDefinedCipherOrder)
	})

	t.Run("policy created from a predefined policy", func(t *testing.T) {
		p, ok := lbPolicies["mqlv-tls12"]
		require.True(t, ok)
		got := parseClassicSslNegotiationPolicy(p.PolicyAttributeDescriptions)
		require.NotNil(t, got.referenceSecurityPolicy)
		assert.Equal(t, "ELBSecurityPolicy-TLS-1-2-2017-01", *got.referenceSecurityPolicy)
		assert.Equal(t, []any{"TLSv1.2"}, got.sslProtocols)
		assert.Len(t, got.ciphers, 12)
		assert.True(t, got.serverDefinedCipherOrder)
	})

	t.Run("reference policy, client cipher order, and empty attributes", func(t *testing.T) {
		// Synthetic: a policy created from a predefined one with client cipher
		// order, plus an attribute without a name; no target showed the latter.
		got := parseClassicSslNegotiationPolicy([]elbv1types.PolicyAttributeDescription{
			{AttributeName: aws.String("Reference-Security-Policy"), AttributeValue: aws.String("ELBSecurityPolicy-TLS-1-2-2017-01")},
			{AttributeName: aws.String("Server-Defined-Cipher-Order"), AttributeValue: aws.String("false")},
			{AttributeName: aws.String("Protocol-SSLv3"), AttributeValue: aws.String("false")},
			{AttributeName: aws.String("Protocol-TLSv1.2"), AttributeValue: aws.String("true")},
			{AttributeName: aws.String("RC4-SHA"), AttributeValue: aws.String("false")},
			{AttributeName: aws.String("AES128-GCM-SHA256"), AttributeValue: aws.String("true")},
			{AttributeName: nil, AttributeValue: aws.String("true")},
		})
		require.NotNil(t, got.referenceSecurityPolicy)
		assert.Equal(t, "ELBSecurityPolicy-TLS-1-2-2017-01", *got.referenceSecurityPolicy)
		assert.False(t, got.serverDefinedCipherOrder)
		assert.Equal(t, []any{"TLSv1.2"}, got.sslProtocols)
		assert.Equal(t, []any{"AES128-GCM-SHA256"}, got.ciphers)
	})

	t.Run("no attributes", func(t *testing.T) {
		// Synthetic: empty attribute list; no target showed this.
		got := parseClassicSslNegotiationPolicy(nil)
		assert.Nil(t, got.referenceSecurityPolicy)
		assert.Equal(t, []any{}, got.sslProtocols)
		assert.Equal(t, []any{}, got.ciphers)
		assert.False(t, got.serverDefinedCipherOrder)
	})
}

func TestClassicListenerPortsByPolicy(t *testing.T) {
	// Synthetic: listener descriptions in the SDK shape, converted to dicts the
	// way buildElbClassicLoadBalancerResource does; two HTTPS listeners share a
	// policy and an HTTP listener has none.
	dicts, err := convert.JsonToDictSlice([]elbv1types.ListenerDescription{
		{
			Listener:    &elbv1types.Listener{LoadBalancerPort: 443, Protocol: aws.String("HTTPS")},
			PolicyNames: []string{"mqlv-tls10", "AWSConsole-LBCookieStickinessPolicy"},
		},
		{
			Listener:    &elbv1types.Listener{LoadBalancerPort: 8443, Protocol: aws.String("SSL")},
			PolicyNames: []string{"mqlv-tls10"},
		},
		{
			Listener: &elbv1types.Listener{LoadBalancerPort: 80, Protocol: aws.String("HTTP")},
		},
		{PolicyNames: []string{"orphan"}},
	})
	require.NoError(t, err)

	got := classicListenerPortsByPolicy(dicts)
	assert.Equal(t, []any{int64(443), int64(8443)}, got["mqlv-tls10"])
	assert.Equal(t, []any{int64(443)}, got["AWSConsole-LBCookieStickinessPolicy"])
	assert.NotContains(t, got, "orphan")
	assert.Len(t, got, 2)
}

func TestTargetGroupQuicCidEncryption(t *testing.T) {
	// Synthetic: QUIC connection ID encryption not enabled; no target showed this.
	status, reason := targetGroupQuicCidEncryption(nil)
	assert.Nil(t, status.Value)
	assert.Nil(t, reason.Value)
	assert.Equal(t, "", quicCidEncryptionSecretArn(nil))

	secretArn := "arn:aws:secretsmanager:us-east-1:123456789012:secret:elb-quic-abc"
	// Synthetic: an active secret reports no reason; no target showed this.
	active := &elbtypes.QuicCidEncryption{SecretArn: aws.String(secretArn), SecretStatus: elbtypes.QuicCidEncryptionSecretStatusEnumActive}
	status, reason = targetGroupQuicCidEncryption(active)
	assert.Equal(t, "active", status.Value)
	assert.Nil(t, reason.Value)
	assert.Equal(t, secretArn, quicCidEncryptionSecretArn(active))

	// Synthetic: an impaired secret the load balancer lost access to still resolves; no target showed this.
	denied := &elbtypes.QuicCidEncryption{
		SecretArn:    aws.String(secretArn),
		SecretStatus: elbtypes.QuicCidEncryptionSecretStatusEnumImpaired,
		Reason:       elbtypes.QuicCidEncryptionSecretReasonEnumSecretAccessDenied,
	}
	status, reason = targetGroupQuicCidEncryption(denied)
	assert.Equal(t, "impaired", status.Value)
	assert.Equal(t, "Secret.AccessDenied", reason.Value)
	assert.Equal(t, secretArn, quicCidEncryptionSecretArn(denied))

	// Synthetic: a deleted secret has nothing to resolve; no target showed this.
	deleted := &elbtypes.QuicCidEncryption{
		SecretArn:    aws.String(secretArn),
		SecretStatus: elbtypes.QuicCidEncryptionSecretStatusEnumImpaired,
		Reason:       elbtypes.QuicCidEncryptionSecretReasonEnumSecretDeleted,
	}
	assert.Equal(t, "", quicCidEncryptionSecretArn(deleted))
}

func TestEnforcesTlsAcceptsListenersThatOnlyRedirectToHTTPS(t *testing.T) {
	const listenerArn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/0123456789abcdef/0123456789abcdef"
	redirect := func(protocol *string) elbtypes.Action {
		return elbtypes.Action{Type: elbtypes.ActionTypeEnumRedirect, RedirectConfig: &elbtypes.RedirectActionConfig{Protocol: protocol}}
	}
	toHTTPS := redirect(aws.String("HTTPS"))
	forward := elbtypes.Action{Type: elbtypes.ActionTypeEnumForward}
	read := func(t *testing.T, action elbtypes.Action, protocol elbtypes.ProtocolEnum, rules []elbtypes.Action, rulesErr error) *plugin.TValue[bool] {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			switch in := params.(type) {
			case *elasticloadbalancingv2.DescribeListenersInput:
				return &elasticloadbalancingv2.DescribeListenersOutput{Listeners: []elbtypes.Listener{
					{ListenerArn: aws.String("other"), Protocol: elbtypes.ProtocolEnumHttps, DefaultActions: []elbtypes.Action{forward}},
					{ListenerArn: aws.String(listenerArn), Protocol: protocol, DefaultActions: []elbtypes.Action{action}},
				}}, nil
			case *elasticloadbalancingv2.DescribeRulesInput:
				if rulesErr != nil {
					return nil, rulesErr
				}
				assert.Equal(t, listenerArn, aws.ToString(in.ListenerArn))
				out := &elasticloadbalancingv2.DescribeRulesOutput{Rules: []elbtypes.Rule{{IsDefault: new(true), Actions: []elbtypes.Action{action}}}}
				for _, a := range rules {
					out.Rules = append(out.Rules, elbtypes.Rule{Actions: []elbtypes.Action{a}})
				}
				return out, nil
			}
			return nil, fmt.Errorf("unexpected operation %T", params)
		})
		lb := &mqlAwsElbLoadbalancer{MqlRuntime: rt}
		lb.Arn = setString("arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/0123456789abcdef")
		return lb.GetEnforcesTls()
	}

	// Synthetic: an HTTPS listener next to a second one that varies.
	http := elbtypes.ProtocolEnumHttp
	for _, tc := range []struct {
		name     string
		action   elbtypes.Action
		protocol elbtypes.ProtocolEnum
		rules    []elbtypes.Action
		want     bool
	}{
		{"redirect to HTTPS", toHTTPS, http, nil, true},
		{"every rule redirects to HTTPS", toHTTPS, http, []elbtypes.Action{toHTTPS}, true},
		{"a rule forwards", toHTTPS, http, []elbtypes.Action{toHTTPS, forward}, false},
		{"redirect to HTTP", redirect(aws.String("HTTP")), http, nil, false},
		{"redirect keeps the protocol", redirect(aws.String("#{protocol}")), http, nil, false},
		{"redirect names no protocol", redirect(nil), http, nil, false},
		{"forward", forward, http, nil, false},
		{"TCP listener", forward, elbtypes.ProtocolEnumTcp, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := read(t, tc.action, tc.protocol, tc.rules, nil)
			require.NoError(t, got.Error)
			assert.False(t, got.IsNull())
			assert.Equal(t, tc.want, got.Data)
		})
	}

	// Synthetic: the refusal of a role without elasticloadbalancing:DescribeRules.
	denied := awsAPIErr(403, "AccessDenied", "User is not authorized to perform: elasticloadbalancing:DescribeRules")
	t.Run("rules refused, structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		got := read(t, toHTTPS, http, nil, denied)
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})
	t.Run("rules refused, structured errors on", func(t *testing.T) {
		enableStructuredErrors(t)
		requireForbidden(t, read(t, toHTTPS, http, nil, denied).Error, "elasticloadbalancing:DescribeRules")
	})
}

func TestLoadbalancerDesyncMitigationMode(t *testing.T) {
	const (
		classic = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/classic/web"
		v2      = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188"
	)
	read := func(t *testing.T, arn string, answer any) *plugin.TValue[string] {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			if err, ok := answer.(error); ok {
				return nil, err
			}
			return answer, nil
		})
		return (&mqlAwsElbLoadbalancer{MqlRuntime: rt, Arn: setString(arn), Name: setString("web")}).GetDesyncMitigationMode()
	}
	v1Output := func(attrs ...elbv1types.AdditionalAttribute) any {
		return &elasticloadbalancing.DescribeLoadBalancerAttributesOutput{LoadBalancerAttributes: &elbv1types.LoadBalancerAttributes{AdditionalAttributes: attrs}}
	}
	v2Output := func(attrs ...elbtypes.LoadBalancerAttribute) any {
		return &elasticloadbalancingv2.DescribeLoadBalancerAttributesOutput{Attributes: attrs}
	}

	for _, tc := range []struct {
		name   string
		arn    string
		answer any
		want   string
	}{
		// Measured: a Classic and an Application Load Balancer, eu-west-3, 2026-12-29. A Network Load Balancer has no such attribute.
		// Synthetic: a classic answer without the attribute; no target showed this.
		{"classic", classic, v1Output(elbv1types.AdditionalAttribute{Key: aws.String("elb.http.desyncmitigationmode"), Value: aws.String("monitor")}), "monitor"},
		{"application", v2, v2Output(elbtypes.LoadBalancerAttribute{Key: aws.String("routing.http.desync_mitigation_mode"), Value: aws.String("strictest")}), "strictest"},
		{"classic without the attribute", classic, v1Output(), ""},
		{"network", v2, v2Output(elbtypes.LoadBalancerAttribute{Key: aws.String("load_balancing.cross_zone.enabled"), Value: aws.String("true")}), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := read(t, tc.arn, tc.answer)
			require.NoError(t, got.Error)
			assert.Equal(t, tc.want, got.Data)
			assert.Equal(t, tc.want == "", got.IsNull())
		})
	}

	// Synthetic: the refusal of a role without the permission.
	t.Run("refused", func(t *testing.T) {
		enableStructuredErrors(t)
		denied := awsAPIErr(403, "AccessDenied", "User is not authorized to perform: elasticloadbalancing:DescribeLoadBalancerAttributes")
		requireForbidden(t, read(t, classic, denied).Error, "elasticloadbalancing:DescribeLoadBalancerAttributes")
		requireForbidden(t, read(t, v2, denied).Error, "elasticloadbalancing:DescribeLoadBalancerAttributes")
	})
}
