// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/cognitiveservices/armcognitiveservices/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestEnumDataPtr(t *testing.T) {
	// Synthetic: absent enum stays null rather than ""; no target showed this.
	assert.Nil(t, enumDataPtr[armcognitiveservices.IsolationMode](nil).Value)
	// Synthetic: present enum keeps its wire value; no target showed this.
	assert.Equal(t, "AllowOnlyApprovedOutbound", enumDataPtr(to.Ptr(armcognitiveservices.IsolationModeAllowOnlyApprovedOutbound)).Value)
}

func TestPtrStrSlice(t *testing.T) {
	// Synthetic: nil entries in an SDK slice are dropped instead of dereferenced; no target showed this.
	assert.Equal(t, []any{"a", "b"}, ptrStrSlice([]*string{to.Ptr("a"), nil, to.Ptr("b")}))
	assert.Equal(t, []any{}, ptrStrSlice(nil))
}

func decodeOutboundRule(t *testing.T, raw string) *armcognitiveservices.OutboundRuleBasicResource {
	t.Helper()
	var r armcognitiveservices.OutboundRuleBasicResource
	require.NoError(t, r.UnmarshalJSON([]byte(raw)))
	return &r
}

func TestOutboundRuleArgs(t *testing.T) {
	t.Run("FQDN rule", func(t *testing.T) {
		// Synthetic: documented FQDN rule shape; no target showed this.
		r := decodeOutboundRule(t, `{"id":"x","name":"pypi","properties":{"type":"FQDN","category":"UserDefined","status":"Active","destination":"pypi.org"}}`)
		args := outboundRuleArgs(r.Properties)
		assert.Equal(t, "FQDN", args["type"].Value)
		assert.Equal(t, "UserDefined", args["category"].Value)
		assert.Equal(t, "Active", args["status"].Value)
		assert.Equal(t, "pypi.org", args["fqdnDestination"].Value)
		assert.Nil(t, args["serviceTag"].Value)
		assert.Nil(t, args["privateEndpointServiceResourceId"].Value)
		assert.Nil(t, args["action"].Value)
	})

	t.Run("private endpoint rule", func(t *testing.T) {
		// Synthetic: documented private endpoint rule shape; no target showed this.
		r := decodeOutboundRule(t, `{"name":"kv","properties":{"type":"PrivateEndpoint","category":"Required","status":"Inactive","parentRuleNames":["base"],"fqdns":["kv.vault.azure.net"],"destination":{"serviceResourceId":"/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv","subresourceTarget":"vault"}}}`)
		args := outboundRuleArgs(r.Properties)
		assert.Equal(t, "PrivateEndpoint", args["type"].Value)
		assert.Equal(t, "/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv", args["privateEndpointServiceResourceId"].Value)
		assert.Equal(t, "vault", args["privateEndpointSubresourceTarget"].Value)
		assert.Equal(t, []any{"kv.vault.azure.net"}, args["privateEndpointFqdns"].Value)
		assert.Equal(t, []any{"base"}, args["parentRuleNames"].Value)
		assert.Nil(t, args["fqdnDestination"].Value)
	})

	t.Run("service tag rule", func(t *testing.T) {
		// Synthetic: documented service tag rule shape; no target showed this.
		r := decodeOutboundRule(t, `{"name":"st","properties":{"type":"ServiceTag","category":"Recommended","destination":{"serviceTag":"AzureMonitor","action":"Deny","protocol":"TCP","portRanges":"443","addressPrefixes":["10.0.0.0/8"]}}}`)
		args := outboundRuleArgs(r.Properties)
		assert.Equal(t, "AzureMonitor", args["serviceTag"].Value)
		assert.Equal(t, "Deny", args["action"].Value)
		assert.Equal(t, "TCP", args["serviceTagProtocol"].Value)
		assert.Equal(t, "443", args["serviceTagPortRanges"].Value)
		assert.Equal(t, []any{"10.0.0.0/8"}, args["serviceTagAddressPrefixes"].Value)
		assert.Nil(t, args["status"].Value)
	})

	t.Run("unknown type and absent properties", func(t *testing.T) {
		// Synthetic: a rule type newer than the SDK decodes into the base type; no target showed this.
		r := decodeOutboundRule(t, `{"name":"n","properties":{"type":"Future","status":"Failed","errorInformation":"boom"}}`)
		args := outboundRuleArgs(r.Properties)
		assert.Equal(t, "Future", args["type"].Value)
		assert.Equal(t, "boom", args["errorInformation"].Value)
		assert.Nil(t, args["fqdnDestination"].Value)
		// Synthetic: no properties at all; no target showed this.
		args = outboundRuleArgs(nil)
		assert.Nil(t, args["type"].Value)
		assert.Equal(t, []any{}, args["parentRuleNames"].Value)
	})
}

func TestManagedNetworkToMql(t *testing.T) {
	// Synthetic: documented managed network list entry; no target showed this.
	var mn armcognitiveservices.ManagedNetworkSettingsPropertiesBasicResource
	require.NoError(t, mn.UnmarshalJSON([]byte(`{"id":"/subscriptions/s/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/managedNetworks/default","name":"default","properties":{"provisioningState":"Succeeded","managedNetwork":{"isolationMode":"AllowOnlyApprovedOutbound","managedNetworkKind":"V2","firewallSku":"Standard","firewallPublicIpAddress":"203.0.113.4","networkId":"net-1","changeableIsolationModes":["AllowInternetOutbound"],"status":{"status":"Active"}}}}`)))
	got, err := managedNetworkToMql(cacheIDTestRuntime(), &mn)
	require.NoError(t, err)
	assert.Equal(t, "AllowOnlyApprovedOutbound", got.IsolationMode.Data)
	assert.Equal(t, "V2", got.Kind.Data)
	assert.Equal(t, "Standard", got.FirewallSku.Data)
	assert.Equal(t, "203.0.113.4", got.FirewallPublicIpAddress.Data)
	assert.Equal(t, "Active", got.Status.Data)
	assert.Equal(t, "Succeeded", got.ProvisioningState.Data)
	assert.Equal(t, []any{"AllowInternetOutbound"}, got.ChangeableIsolationModes.Data)

	// Synthetic: a managed network with no settings reports null, not "Disabled"; no target showed this.
	empty, err := managedNetworkToMql(cacheIDTestRuntime(), &armcognitiveservices.ManagedNetworkSettingsPropertiesBasicResource{
		ID: to.Ptr("/subscriptions/s/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/managedNetworks/empty"),
	})
	require.NoError(t, err)
	assert.NotZero(t, empty.IsolationMode.State&plugin.StateIsNull)
	assert.NotZero(t, empty.Status.State&plugin.StateIsNull)
}

func TestAgentAuthorizationScheme(t *testing.T) {
	decode := func(raw string) armcognitiveservices.ApplicationAuthorizationPolicyClassification {
		var p armcognitiveservices.AgenticApplicationProperties
		require.NoError(t, p.UnmarshalJSON([]byte(`{"authorizationPolicy":`+raw+`}`)))
		return p.AuthorizationPolicy
	}
	// Synthetic: each documented scheme decodes into its own variant; no target showed this.
	assert.Equal(t, "Default", agentAuthorizationScheme(decode(`{"type":"Default"}`)).Value)
	assert.Equal(t, "OrganizationScope", agentAuthorizationScheme(decode(`{"type":"OrganizationScope"}`)).Value)
	assert.Equal(t, "Channels", agentAuthorizationScheme(decode(`{"type":"Channels"}`)).Value)
	// Synthetic: Custom falls to the base type and still reports its scheme; no target showed this.
	assert.Equal(t, "Custom", agentAuthorizationScheme(decode(`{"type":"Custom"}`)).Value)
	// Synthetic: no authorization policy is null; no target showed this.
	assert.Nil(t, agentAuthorizationScheme(nil).Value)
}

func TestAgentDeploymentArgs(t *testing.T) {
	decode := func(raw string) armcognitiveservices.AgentDeploymentPropertiesClassification {
		var d armcognitiveservices.AgentDeployment
		require.NoError(t, d.UnmarshalJSON([]byte(`{"properties":`+raw+`}`)))
		return d.Properties
	}

	// Synthetic: hosted deployment with replica bounds and duplicate protocol versions; no target showed this.
	args := agentDeploymentArgs(decode(`{"deploymentType":"Hosted","deploymentId":"dep-1","state":"Running","provisioningState":"Succeeded","minReplicas":1,"maxReplicas":3,"protocols":[{"protocol":"Responses","version":"1"},{"protocol":"A2A","version":"0.3"},{"protocol":"Responses","version":"2"}],"agents":[{"agentId":"id-1","agentName":"helper","agentVersion":"4"}]}`))
	assert.Equal(t, "Hosted", args["deploymentType"].Value)
	assert.Equal(t, "dep-1", args["deploymentId"].Value)
	assert.Equal(t, "Running", args["state"].Value)
	assert.Equal(t, int64(1), args["minReplicas"].Value)
	assert.Equal(t, int64(3), args["maxReplicas"].Value)
	assert.Equal(t, []any{"Responses", "A2A"}, args["protocols"].Value)
	assert.Equal(t, []any{map[string]any{"agentId": "id-1", "agentName": "helper", "agentVersion": "4"}}, args["agents"].Value)

	// Synthetic: managed deployment has no replica bounds, so they stay null; no target showed this.
	args = agentDeploymentArgs(decode(`{"deploymentType":"Managed","state":"Stopped"}`))
	assert.Equal(t, "Managed", args["deploymentType"].Value)
	assert.Equal(t, "Stopped", args["state"].Value)
	assert.Nil(t, args["minReplicas"].Value)
	assert.Nil(t, args["maxReplicas"].Value)

	// Synthetic: no properties; no target showed this.
	args = agentDeploymentArgs(nil)
	assert.Nil(t, args["state"].Value)
}

func TestAgentApplicationToMql(t *testing.T) {
	const appId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/projects/p/applications/app"
	// Synthetic: documented agent application shape; no target showed this.
	var app armcognitiveservices.AgentApplication
	require.NoError(t, app.UnmarshalJSON([]byte(`{"id":"`+appId+`","name":"app","properties":{"displayName":"App","baseUrl":"https://example.invalid/app","isEnabled":true,"provisioningState":"Succeeded","authorizationPolicy":{"type":"OrganizationScope"},"agents":[{"agentId":"id-1","agentName":"helper"}],"defaultInstanceIdentity":{"clientId":"c","principalId":"p-1","tenantId":"t","kind":"AgentInstance","type":"System"},"trafficRoutingPolicy":{"protocol":"FixedRatio","rules":[{"ruleId":"r1","deploymentId":"dep-1","trafficPercentage":80},{"ruleId":"r2","deploymentId":"dep-2","trafficPercentage":20}]}}}`)))

	got, err := agentApplicationToMql(cacheIDTestRuntime(), &app)
	require.NoError(t, err)
	assert.Equal(t, "OrganizationScope", got.AuthorizationScheme.Data)
	assert.True(t, got.IsEnabled.Data)
	assert.Equal(t, "FixedRatio", got.TrafficRoutingProtocol.Data)
	require.Len(t, got.TrafficRoutingRules.Data, 2)
	r2 := got.TrafficRoutingRules.Data[1].(*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationTrafficRoutingRule)
	assert.Equal(t, int64(20), r2.TrafficPercentage.Data)
	assert.Equal(t, "dep-2", r2.cacheDeploymentId)
	assert.Same(t, got, r2.cacheApp)

	ident, err := got.defaultInstanceIdentity()
	require.NoError(t, err)
	assert.Equal(t, "p-1", ident.PrincipalId.Data)
	assert.Equal(t, "AgentInstance", ident.Kind.Data)
	assert.Equal(t, "System", ident.ManagementType.Data)

	// Synthetic: no blueprint identity is a null, not a blank identity; no target showed this.
	bp, err := got.agentIdentityBlueprint()
	require.NoError(t, err)
	assert.Nil(t, bp)
	assert.NotZero(t, got.AgentIdentityBlueprint.State&plugin.StateIsNull)
}

func TestFindAgentDeployment(t *testing.T) {
	mk := func(name, depId string) *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeployment {
		return &mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeployment{
			Name:         plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
			DeploymentId: plugin.TValue[string]{Data: depId, State: plugin.StateIsSet},
		}
	}
	blue, green := mk("blue", "dep-1"), mk("green", "dep-2")
	deps := []any{blue, green}
	// Synthetic: rule names the deployment by its deploymentId; no target showed this.
	assert.Same(t, green, findAgentDeployment(deps, "dep-2"))
	// Synthetic: rule names the deployment by resource name; no target showed this.
	assert.Same(t, blue, findAgentDeployment(deps, "blue"))
	// Synthetic: rule points at a deleted deployment; no target showed this.
	assert.Nil(t, findAgentDeployment(deps, "dep-3"))
	assert.Nil(t, findAgentDeployment(deps, ""))
}

func TestRaiEgressHeaderTransforms(t *testing.T) {
	// Synthetic: a literal value (write-only) next to a secret reference; no target showed this.
	var rule armcognitiveservices.RaiEgressRule
	require.NoError(t, rule.UnmarshalJSON([]byte(`{"name":"r","ruleType":"Fqdn","action":{"actionType":"Transform","headers":[{"name":"X-Static","operation":"Set","value":"do-not-copy"},{"name":"Authorization","operation":"Insert","valueRef":{"secretRef":{"secretId":"sec-1","format":"Bearer {value}"}}},{"name":"X-Token","operation":"Set","valueRef":{"managedIdentityRef":{"resource":"https://example.invalid"}}}]}}`)))
	got := raiEgressHeaderTransforms(rule.Action.Headers)
	require.Len(t, got, 3)
	assert.Equal(t, map[string]any{"name": "X-Static", "operation": "Set"}, got[0])
	assert.Equal(t, map[string]any{"name": "Authorization", "operation": "Insert", "secretId": "sec-1", "format": "Bearer {value}"}, got[1])
	assert.Equal(t, map[string]any{"name": "X-Token", "operation": "Set", "managedIdentityResource": "https://example.invalid"}, got[2])
}

func TestRaiExternalSafetyProviderSecretURI(t *testing.T) {
	// Synthetic: vault URI with the trailing slash ARM returns; no target showed this.
	assert.Equal(t, "https://kv.vault.azure.net/secrets/api-key", raiExternalSafetyProviderSecretURI("https://kv.vault.azure.net/", "api-key"))
	// Synthetic: missing either part means no secret to resolve; no target showed this.
	assert.Equal(t, "", raiExternalSafetyProviderSecretURI("", "api-key"))
	assert.Equal(t, "", raiExternalSafetyProviderSecretURI("https://kv.vault.azure.net", " "))
}

func TestRaiExternalSafetyProviderToMqlNeverCarriesSecretValue(t *testing.T) {
	// Synthetic: documented safety provider shape; no target showed this.
	var sp armcognitiveservices.RaiExternalSafetyProviderSchema
	require.NoError(t, sp.UnmarshalJSON([]byte(`{"id":"/subscriptions/s/providers/Microsoft.CognitiveServices/raiExternalSafetyProviders/sp","name":"sp","properties":{"providerName":"Acme","mode":"sync","url":"https://example.invalid/hook","keyVaultUri":"https://kv.vault.azure.net","secretName":"acme-key","createdAt":"2026-11-01T00:00:00Z"}}`)))
	got, err := raiExternalSafetyProviderToMql(cacheIDTestRuntime(), &sp)
	require.NoError(t, err)
	assert.Equal(t, "Acme", got.ProviderName.Data)
	assert.Equal(t, "sync", got.Mode.Data)
	assert.Equal(t, "acme-key", got.SecretName.Data)
	assert.Equal(t, "https://kv.vault.azure.net/secrets/acme-key", got.cacheSecretURI)
	assert.Equal(t, 2026, got.CreatedAt.Data.Year())
}

func TestFindRaiExternalSafetyProvider(t *testing.T) {
	mk := func(name, providerName string) *mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider {
		return &mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider{
			Name:         plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
			ProviderName: plugin.TValue[string]{Data: providerName, State: plugin.StateIsSet},
		}
	}
	a, b := mk("acme", "Other"), mk("beta", "acme")
	// Synthetic: resource name wins over another provider's providerName; no target showed this.
	assert.Same(t, a, findRaiExternalSafetyProvider([]any{b, a}, "ACME"))
	// Synthetic: falls back to providerName; no target showed this.
	assert.Same(t, a, findRaiExternalSafetyProvider([]any{a, b}, "other"))
	assert.Nil(t, findRaiExternalSafetyProvider([]any{a, b}, "gone"))
}

func TestRaiToolLabelToMql(t *testing.T) {
	const accountId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a"
	// Synthetic: documented tool label shape with two project scopes; no target showed this.
	var l armcognitiveservices.RaiToolLabel
	require.NoError(t, l.UnmarshalJSON([]byte(`{"id":"`+accountId+`/raiToolLabels/web","name":"web","properties":{"toolConnectionName":"Web_Search","accountScope":{"labelValues":{"trust":"low"}},"projectScopes":[{"project":"p1","labelValues":{"trust":"high"}},{"project":"p2","labelValues":{"trust":"none"}}]}}`)))
	got, err := raiToolLabelToMql(cacheIDTestRuntime(), accountId, &l)
	require.NoError(t, err)
	assert.Equal(t, "Web_Search", got.ToolConnectionName.Data)
	assert.Equal(t, map[string]any{"trust": "low"}, got.AccountLabels.Data)
	require.Len(t, got.ProjectScopes.Data, 2)
	p2 := got.ProjectScopes.Data[1].(*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiToolLabelProjectScope)
	assert.Equal(t, map[string]any{"trust": "none"}, p2.Labels.Data)
	assert.Equal(t, "p2", p2.cacheProjectName)
	assert.Equal(t, accountId, p2.cacheAccountId)
}

type fakeFoundryPager struct {
	pages []fakeFoundryPage
}

type fakeFoundryPage struct {
	items []*string
	err   error
}

func (p *fakeFoundryPager) More() bool { return len(p.pages) > 0 }

func (p *fakeFoundryPager) NextPage(context.Context) (fakeFoundryPage, error) {
	page := p.pages[0]
	p.pages = p.pages[1:]
	return page, page.err
}

func TestListCognitiveFoundry(t *testing.T) {
	respErr := func(code int) error { return &azcore.ResponseError{StatusCode: code} }
	run := func(pages ...fakeFoundryPage) (*plugin.TValue[[]any], []any, error) {
		field := &plugin.TValue[[]any]{}
		res, err := listCognitiveFoundry(field, "perm", "things", &fakeFoundryPager{pages: pages},
			func(p fakeFoundryPage) []*string { return p.items },
			func(s *string) (plugin.Resource, error) { return nil, nil })
		return field, res, err
	}

	// Synthetic: two pages with a nil row; no target showed this.
	_, res, err := run(fakeFoundryPage{items: []*string{to.Ptr("a"), nil}}, fakeFoundryPage{items: []*string{to.Ptr("b")}})
	require.NoError(t, err)
	assert.Len(t, res, 2)

	// Synthetic: an account whose kind does not support the surface answers 404 or 400; no target showed this.
	for _, code := range []int{http.StatusNotFound, http.StatusBadRequest} {
		_, res, err = run(fakeFoundryPage{err: respErr(code)})
		require.NoError(t, err)
		assert.Equal(t, []any{}, res)
	}

	// Synthetic: a refused read is null for this field, not an empty list; no target showed this.
	field, res, err := run(fakeFoundryPage{err: respErr(http.StatusForbidden)})
	require.NoError(t, err)
	assert.Nil(t, res)
	assert.NotZero(t, field.State&plugin.StateIsNull)

	// Synthetic: a failure after the first page must not report a truncated list; no target showed this.
	_, _, err = run(fakeFoundryPage{items: []*string{to.Ptr("a")}}, fakeFoundryPage{err: respErr(http.StatusNotFound)})
	require.Error(t, err)

	// Synthetic: throttling is an error, not an empty list; no target showed this.
	_, _, err = run(fakeFoundryPage{err: respErr(http.StatusTooManyRequests)})
	require.Error(t, err)

	// Synthetic: transport failure; no target showed this.
	_, _, err = run(fakeFoundryPage{err: errors.New("dial tcp: refused")})
	require.Error(t, err)
}
