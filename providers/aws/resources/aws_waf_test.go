// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/wafv2"
	waftypes "github.com/aws/aws-sdk-go-v2/service/wafv2/types"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// TestElbWebAclNullForNonApplicationLB verifies that webAcl() short-circuits to a
// set-null value for every load balancer type that cannot carry a WAFv2 web ACL
// (Network, Gateway, Classic, or an unset type), without reaching the WAFv2 API.
func TestElbWebAclNullForNonApplicationLB(t *testing.T) {
	for _, elbType := range []string{"network", "gateway", "classic", ""} {
		t.Run("elbType="+elbType, func(t *testing.T) {
			lb := &mqlAwsElbLoadbalancer{}
			lb.ElbType = plugin.TValue[string]{Data: elbType, State: plugin.StateIsSet}
			result, err := lb.webAcl()
			require.NoError(t, err)
			require.Nil(t, result)
			assert.True(t, lb.WebAcl.IsNull())
			assert.True(t, lb.WebAcl.IsSet())
		})
	}
}

// TestWafAssociatedLoadBalancersEmptyForCloudFront verifies that a
// CloudFront-scoped web ACL returns an empty association list (CloudFront ACLs
// attach through distributions, not the regional ListResourcesForWebACL API),
// without reaching the WAFv2 API.
func TestWafAssociatedLoadBalancersEmptyForCloudFront(t *testing.T) {
	acl := &mqlAwsWafAcl{}
	acl.Scope = plugin.TValue[string]{Data: "CLOUDFRONT", State: plugin.StateIsSet}
	result, err := acl.associatedLoadBalancers()
	require.NoError(t, err)
	assert.Empty(t, result)
}

// TestWafScopesFor pins which scopes a query covers. CLOUDFRONT and REGIONAL
// are separate estates: CloudFront web ACLs live only in us-east-1, regional
// ones are per-region, and neither on its own describes an account's WAF
// posture. So no scope has to mean both, not a default of one.
func TestWafScopesFor(t *testing.T) {
	assert.Equal(t, []string{"CLOUDFRONT"}, wafScopesFor("CLOUDFRONT"))
	assert.Equal(t, []string{"REGIONAL"}, wafScopesFor("REGIONAL"))

	both := []string{"CLOUDFRONT", "REGIONAL"}
	assert.Equal(t, both, wafScopesFor(""), "no scope covers both")

	// An unrecognized scope is not silently treated as one of the two, since
	// picking either would report a partial estate as the whole one.
	assert.Equal(t, both, wafScopesFor("Regional"))
	assert.Equal(t, both, wafScopesFor("global"))
}

// TestWafScopeArg pins where aws.waf takes its scope from: a scope named in the
// query wins, the connection's --scope applies when the query names none, and
// neither means both scopes.
func TestWafScopeArg(t *testing.T) {
	named := map[string]*llx.RawData{"scope": llx.StringData("CLOUDFRONT")}
	assert.Equal(t, "CLOUDFRONT", wafScopeArg(named, "REGIONAL"), "the query's scope wins over --scope")

	assert.Equal(t, "REGIONAL", wafScopeArg(map[string]*llx.RawData{}, "REGIONAL"), "--scope applies when the query names none")
	assert.Equal(t, "", wafScopeArg(map[string]*llx.RawData{}, ""), "no scope anywhere lists both")
}

// TestWafRegionsFor pins where each scope is queried. CLOUDFRONT is pinned to
// us-east-1, which is where WAF keeps those ACLs regardless of where the
// distribution serves from; REGIONAL takes the connection's whole region list,
// because querying only the default region reported an empty estate for every
// account whose ACLs live anywhere else.
func TestWafRegionsFor(t *testing.T) {
	conn := testConn("us-east-1", "eu-west-1", "ap-southeast-2")

	cloudfront, err := wafRegionsFor(conn, "CLOUDFRONT")
	require.NoError(t, err)
	assert.Equal(t, []string{"us-east-1"}, cloudfront)

	regional, err := wafRegionsFor(conn, "REGIONAL")
	require.NoError(t, err)
	assert.Equal(t, []string{"us-east-1", "eu-west-1", "ap-southeast-2"}, regional,
		"regional resources exist per region, so every region is queried")
}

func TestParseWafv2WebAclArn(t *testing.T) {
	// Synthetic: regional web ACL ARN in the documented format.
	region, scope, name, id, err := parseWafv2WebAclArn("arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/my-acl/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111")
	require.NoError(t, err)
	assert.Equal(t, "eu-west-1", region)
	assert.Equal(t, wafScopeRegional, scope)
	assert.Equal(t, "my-acl", name)
	assert.Equal(t, "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111", id)

	// Synthetic: a global ARN is a CLOUDFRONT-scoped ACL.
	region, scope, _, _, err = parseWafv2WebAclArn("arn:aws:wafv2:us-east-1:123456789012:global/webacl/edge/abc")
	require.NoError(t, err)
	assert.Equal(t, "us-east-1", region)
	assert.Equal(t, wafScopeCloudfront, scope)

	// Synthetic: malformed and non-web-ACL ARNs are rejected.
	for _, bad := range []string{
		"",
		"not-an-arn",
		"arn:aws:waf::123456789012:webacl/abc",
		"arn:aws:wafv2:eu-west-1:123456789012:regional/ipset/my-set/abc",
		"arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/my-acl",
		"arn:aws:wafv2:eu-west-1:123456789012:other/webacl/my-acl/abc",
	} {
		_, _, _, _, err := parseWafv2WebAclArn(bad)
		assert.Error(t, err, bad)
	}
}

// AMPLIFY_GEN_3 can only be associated with CLOUDFRONT-scope ACLs; asking for
// it on a REGIONAL ACL fails with WAFInvalidParameterException.
func TestWafRegionalResourceTypes(t *testing.T) {
	types := wafRegionalResourceTypes
	assert.NotContains(t, types, waftypes.ResourceTypeAmplifyGen3)
	assert.Contains(t, types, waftypes.ResourceTypeApplicationLoadBalancer)
	assert.Contains(t, types, waftypes.ResourceTypeAmplify)
	assert.Len(t, types, len(waftypes.ResourceType("").Values())-1)
}

func TestWebAclForResource(t *testing.T) {
	readers := map[string]struct {
		arn               string
		servicePermission string
		read              func(rt *plugin.Runtime, arn string) *plugin.TValue[*mqlAwsWafAcl]
	}{
		"load balancer": {
			arn:               "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/0123456789abcdef",
			servicePermission: "elasticloadbalancing:GetLoadBalancerWebACL",
			read: func(rt *plugin.Runtime, arn string) *plugin.TValue[*mqlAwsWafAcl] {
				return (&mqlAwsElbLoadbalancer{MqlRuntime: rt, Region: setString("us-east-1"), Arn: setString(arn), ElbType: setString("application")}).GetWebAcl()
			},
		},
		"user pool": {
			arn:               "arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_AbCdEf",
			servicePermission: "cognito-idp:GetWebACLForResource",
			read: func(rt *plugin.Runtime, arn string) *plugin.TValue[*mqlAwsWafAcl] {
				return (&mqlAwsCognitoUserPool{MqlRuntime: rt, Region: setString("us-east-1"), Arn: setString(arn)}).GetWebAcl()
			},
		},
	}
	for name, r := range readers {
		t.Run(name, func(t *testing.T) {
			var acl *waftypes.WebACL
			answer := func(params any) (any, error) {
				in, ok := params.(*wafv2.GetWebACLForResourceInput)
				if !ok {
					return nil, fmt.Errorf("unexpected operation %T", params)
				}
				assert.Equal(t, r.arn, *in.ResourceArn)
				return &wafv2.GetWebACLForResourceOutput{WebACL: acl}, nil
			}

			// Synthetic: no association, then one.
			rt := testRuntime()
			rt.Connection = stubAwsConn(t, answer)
			got := r.read(rt, r.arn)
			require.NoError(t, got.Error)
			assert.True(t, got.IsNull())

			aclArn, aclName := "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/edge/1", "edge"
			acl = &waftypes.WebACL{ARN: &aclArn, Name: &aclName}
			got = r.read(rt, r.arn)
			require.NoError(t, got.Error)
			require.NotNil(t, got.Data)
			assert.Equal(t, "edge", got.Data.Name.Data)
			assert.Equal(t, "REGIONAL", got.Data.Scope.Data)

			// Synthetic: a refusal of the WAF action, then of the resource's own.
			testRefusedRead(t, "wafv2:GetWebACLForResource", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[*mqlAwsWafAcl] {
				return r.read(rt, r.arn)
			})
			testRefusedRead(t, r.servicePermission, func(any) (any, error) {
				return nil, awsAPIErr(400, "AccessDeniedException", "User is not authorized to perform: "+r.servicePermission)
			}, func(rt *plugin.Runtime) *plugin.TValue[*mqlAwsWafAcl] {
				return r.read(rt, r.arn)
			})
		})
	}
}
