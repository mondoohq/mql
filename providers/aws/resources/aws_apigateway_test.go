// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	apigwtypes "github.com/aws/aws-sdk-go-v2/service/apigateway/types"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	apigwv2types "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestApigatewayPolicyJSON(t *testing.T) {
	// Synthetic: the backslash-escaped shape GetRestApis returns for a resource policy.
	escaped := `{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"execute-api:Invoke\",\"Resource\":\"arn:aws:execute-api:us-east-1:123456789012:abc123/*\"}]}`
	got := apigatewayPolicyJSON(escaped)
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(got), &doc))
	assert.Equal(t, "2012-10-17", doc["Version"])
	assert.Len(t, doc["Statement"], 1)

	// Measured: GetRestApis on a PRIVATE REST API, us-west-2, 2026-11-23 (account
	// and ids replaced). Slashes arrive escaped as well as quotes.
	measured := `{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"execute-api:Invoke\",\"Resource\":\"arn:aws:execute-api:us-west-2:123456789012:abcde12345\/*\",\"Condition\":{\"StringEquals\":{\"aws:SourceVpce\":\"vpce-0123456789abcdef0\"}}}]}`
	got = apigatewayPolicyJSON(measured)
	doc = map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(got), &doc))
	stmt := doc["Statement"].([]any)[0].(map[string]any)
	assert.Equal(t, "arn:aws:execute-api:us-west-2:123456789012:abcde12345/*", stmt["Resource"])

	// Synthetic: a document that already parses passes through unchanged.
	plain := `{"Version":"2012-10-17","Statement":[]}`
	assert.Equal(t, plain, apigatewayPolicyJSON(plain))
	assert.Equal(t, "", apigatewayPolicyJSON(""))
	// Synthetic: garbage stays garbage rather than turning into something else.
	assert.Equal(t, `not json \x`, apigatewayPolicyJSON(`not json \x`))
}

func TestRestApiAdmitsInternet(t *testing.T) {
	regional := []any{"REGIONAL"}
	edge := []any{"EDGE"}
	private := []any{"PRIVATE"}
	// Synthetic: no resource policy on an internet-facing endpoint.
	assert.True(t, restApiAdmitsInternet(regional, false, false))
	assert.True(t, restApiAdmitsInternet(edge, false, false))
	// Synthetic: a policy that grants a wildcard principal without scoping.
	assert.True(t, restApiAdmitsInternet(regional, true, true))
	// Synthetic: a policy that scopes callers.
	assert.False(t, restApiAdmitsInternet(regional, true, false))
	// Synthetic: a PRIVATE endpoint is never reachable from the internet.
	assert.False(t, restApiAdmitsInternet(private, false, false))
	assert.False(t, restApiAdmitsInternet(private, true, true))
	assert.False(t, restApiAdmitsInternet([]any{}, false, false))
}

func TestRestApiIsPublicThroughACustomDomain(t *testing.T) {
	domain := func(name string, endpoint apigwtypes.EndpointType, mode apigwtypes.RoutingMode) apigwtypes.DomainName {
		return apigwtypes.DomainName{
			DomainName: aws.String(name), RoutingMode: mode,
			EndpointConfiguration: &apigwtypes.EndpointConfiguration{Types: []apigwtypes.EndpointType{endpoint}},
		}
	}
	// Synthetic: domain names of each kind, and the APIs each one routes to.
	domains := []apigwtypes.DomainName{
		domain("mapped.example.com", apigwtypes.EndpointTypeRegional, apigwtypes.RoutingModeBasePathMappingOnly),
		domain("ruled.example.com", apigwtypes.EndpointTypeRegional, apigwtypes.RoutingModeRoutingRuleOnly),
		domain("edge.example.com", apigwtypes.EndpointTypeEdge, apigwtypes.RoutingModeRoutingRuleThenBasePathMapping),
		domain("last.example.com", apigwtypes.EndpointTypeEdge, ""),
		domain("private.example.com", apigwtypes.EndpointTypePrivate, apigwtypes.RoutingModeBasePathMappingOnly),
	}
	mappings := map[string][]apigwv2types.ApiMapping{
		"mapped.example.com":  {{ApiId: aws.String("mapped")}},
		"ruled.example.com":   {{ApiId: aws.String("ignored-mapping")}},
		"edge.example.com":    {{ApiId: aws.String("fallback")}},
		"last.example.com":    {{ApiId: aws.String("last")}},
		"private.example.com": {{ApiId: aws.String("private-mapping")}},
	}
	rules := map[string][]apigwv2types.RoutingRule{
		"ruled.example.com": {{Actions: []apigwv2types.RoutingRuleAction{
			{InvokeApi: &apigwv2types.RoutingRuleActionInvokeApi{ApiId: aws.String("ruled")}},
		}}},
	}
	read := func(t *testing.T, id, policy string, disabled bool, refuse error) *plugin.TValue[bool] {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			switch in := params.(type) {
			case *apigateway.GetDomainNamesInput:
				return &apigateway.GetDomainNamesOutput{Items: domains}, nil
			case *apigatewayv2.GetApiMappingsInput:
				return &apigatewayv2.GetApiMappingsOutput{Items: mappings[aws.ToString(in.DomainName)]}, nil
			case *apigatewayv2.ListRoutingRulesInput:
				if refuse != nil {
					return nil, refuse
				}
				return &apigatewayv2.ListRoutingRulesOutput{RoutingRules: rules[aws.ToString(in.DomainName)]}, nil
			}
			return nil, fmt.Errorf("unexpected operation %T", params)
		})
		api := &mqlAwsApigatewayRestapi{MqlRuntime: rt}
		api.Id, api.Region, api.Policy = setString(id), setString("us-east-1"), setString(policy)
		api.Arn = setString("arn:aws:apigateway:us-east-1::/restapis/" + id)
		api.EndpointTypes = plugin.TValue[[]any]{Data: []any{"REGIONAL"}, State: plugin.StateIsSet}
		api.DisableExecuteApiEndpoint = plugin.TValue[bool]{Data: disabled, State: plugin.StateIsSet}
		return api.GetIsPublic()
	}

	const scoped = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"execute-api:Invoke","Resource":"*"}]}`
	for _, tc := range []struct {
		name, id, policy string
		disabled, want   bool
	}{
		{"default endpoint", "unmapped", "", false, true},
		{"mapped to a public domain", "mapped", "", true, true},
		{"mapped, with a policy that scopes callers", "mapped", scoped, true, false},
		{"routed to by a rule", "ruled", "", true, true},
		{"mapped behind routing rules", "fallback", "", true, true},
		{"mapping a rule-only domain ignores", "ignored-mapping", "", true, false},
		{"mapped to a private domain", "private-mapping", "", true, false},
		{"no way in", "unmapped", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := read(t, tc.id, tc.policy, tc.disabled, nil)
			require.NoError(t, got.Error)
			assert.False(t, got.IsNull())
			assert.Equal(t, tc.want, got.Data)
		})
	}

	// Synthetic: the routing rules are refused and every mapping is readable.
	denied := awsAPIErr(403, "AccessDeniedException", "User is not authorized to perform: apigateway:ListRoutingRules")
	t.Run("refused, found on another domain", func(t *testing.T) {
		for _, id := range []string{"mapped", "last"} {
			got := read(t, id, "", true, denied)
			require.NoError(t, got.Error, id)
			assert.True(t, got.Data, id)
		}
	})
	t.Run("refused, structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		got := read(t, "unmapped", "", true, denied)
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})
	t.Run("refused, structured errors on", func(t *testing.T) {
		enableStructuredErrors(t)
		requireForbidden(t, read(t, "unmapped", "", true, denied).Error, "apigateway:ListRoutingRules")
	})
}
