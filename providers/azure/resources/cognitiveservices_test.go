// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/cognitiveservices/armcognitiveservices/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestCognitiveAccountInternetReachable(t *testing.T) {
	tests := []struct {
		name          string
		pna           string
		defaultAction string
		ipRules       []string
		want          bool
	}{
		// Synthetic: public access off wins over an Allow default; no target showed this.
		{"public access disabled", "Disabled", "Allow", nil, false},
		// Synthetic: public access off wins over a catch-all rule; no target showed this.
		{"public access disabled with catch-all rule", "Disabled", "Deny", []string{"0.0.0.0/0"}, false},
		// Synthetic: Allow default admits everything regardless of rules; no target showed this.
		{"allow default", "Enabled", "Allow", []string{"203.0.113.0/24"}, true},
		// Synthetic: no network rule set at all, which Azure treats as Allow; no target showed this.
		{"absent network acls", "Enabled", "", nil, true},
		// Synthetic: accounts created before publicNetworkAccess existed report it empty and are public; no target showed this.
		{"empty public access, absent acls", "", "", nil, true},
		// Synthetic: Deny with only narrow rules; no target showed this.
		{"deny with narrow rules", "Enabled", "Deny", []string{"203.0.113.0/24", "198.51.100.7"}, false},
		// Synthetic: Deny with no rules at all admits nothing public; no target showed this.
		{"deny with no rules", "Enabled", "Deny", nil, false},
		// Synthetic: a catch-all rule behind Deny; no target showed this.
		{"deny with catch-all rule", "Enabled", "Deny", []string{"0.0.0.0/0"}, true},
		// Synthetic: two halves of IPv4 together cover the internet; no target showed this.
		{"deny with split halves", "Enabled", "Deny", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		// Synthetic: the API returns enum values in any case; no target showed this.
		{"lower-case deny", "enabled", "deny", []string{"10.0.0.0/8"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, cognitiveAccountInternetReachable(tt.pna, tt.defaultAction, tt.ipRules))
		})
	}
}

func TestCognitiveAccountCmkKeyURI(t *testing.T) {
	// Synthetic: Key Vault source with the trailing slash ARM returns on vault URIs; no target showed this.
	assert.Equal(t, "https://kv.vault.azure.net/keys/cmk/abc123",
		cognitiveAccountCmkKeyURI("Microsoft.KeyVault", "https://kv.vault.azure.net/", "cmk", "abc123"))
	// Synthetic: versionless key that tracks the latest version; no target showed this.
	assert.Equal(t, "https://kv.vault.azure.net/keys/cmk",
		cognitiveAccountCmkKeyURI("Microsoft.KeyVault", "https://kv.vault.azure.net", "cmk", ""))
	// Synthetic: platform-managed source with stale Key Vault properties left behind; no target showed this.
	assert.Equal(t, "",
		cognitiveAccountCmkKeyURI("Microsoft.CognitiveServices", "https://kv.vault.azure.net/", "cmk", "abc123"))
	// Synthetic: Key Vault source with no key name; no target showed this.
	assert.Equal(t, "", cognitiveAccountCmkKeyURI("Microsoft.KeyVault", "https://kv.vault.azure.net/", "", ""))
}

func TestFindDeploymentByName(t *testing.T) {
	mk := func(name string) *mqlAzureSubscriptionCognitiveServicesServiceAccountDeployment {
		return &mqlAzureSubscriptionCognitiveServicesServiceAccountDeployment{
			Name: plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
		}
	}
	primary := mk("gpt-4o")
	overflow := mk("gpt-4o-standard")
	deployments := []any{primary, overflow}

	// Synthetic: spillover names a sibling deployment; no target showed this.
	assert.Same(t, overflow, findDeploymentByName(deployments, "gpt-4o-standard"))
	// Synthetic: ARM names compare case-insensitively; no target showed this.
	assert.Same(t, overflow, findDeploymentByName(deployments, "GPT-4o-Standard"))
	// Synthetic: spillover target deleted from the account; no target showed this.
	assert.Nil(t, findDeploymentByName(deployments, "gone"))
	// Synthetic: a non-deployment entry is skipped rather than panicking; no target showed this.
	assert.Nil(t, findDeploymentByName([]any{"gpt-4o"}, "gpt-4o"))
}

// TestCognitiveAccountSubResourcesDoNotAlias covers the network rule, user-owned
// storage and network injection entries, whose ids are another resource's ARM
// id. Two accounts naming the same subnet or storage account must still get
// their own entries, or the second account reports the first one's values.
func TestCognitiveAccountSubResourcesDoNotAlias(t *testing.T) {
	const subnet = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet/subnets/shared"
	const storage = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/shared"

	mk := func(name, ruleState, identityClientId string, useMSFT bool) *armcognitiveservices.Account {
		return &armcognitiveservices.Account{
			ID:   to.Ptr("/subscriptions/s/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/" + name),
			Name: to.Ptr(name),
			Properties: &armcognitiveservices.AccountProperties{
				NetworkACLs: &armcognitiveservices.NetworkRuleSet{
					VirtualNetworkRules: []*armcognitiveservices.VirtualNetworkRule{{ID: to.Ptr(subnet), State: to.Ptr(ruleState)}},
				},
				UserOwnedStorage: []*armcognitiveservices.UserOwnedStorage{{ResourceID: to.Ptr(storage), IdentityClientID: to.Ptr(identityClientId)}},
				NetworkInjections: []*armcognitiveservices.NetworkInjection{{
					SubnetArmID:                to.Ptr(subnet),
					Scenario:                   to.Ptr(armcognitiveservices.ScenarioTypeAgent),
					UseMicrosoftManagedNetwork: to.Ptr(useMSFT),
				}},
			},
		}
	}

	runtime := cacheIDTestRuntime()
	// Synthetic: two accounts sharing one subnet and one storage account; no target showed this.
	a, err := cognitiveServicesAccountToMql(runtime, mk("ai-a", "Succeeded", "client-a", false))
	require.NoError(t, err)
	b, err := cognitiveServicesAccountToMql(runtime, mk("ai-b", "NetworkSourceDeleted", "client-b", true))
	require.NoError(t, err)

	ruleA := a.VirtualNetworkRules.Data[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountVirtualNetworkRule)
	ruleB := b.VirtualNetworkRules.Data[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountVirtualNetworkRule)
	assert.Equal(t, "Succeeded", ruleA.State.Data)
	assert.Equal(t, "NetworkSourceDeleted", ruleB.State.Data)
	// The public id stays the subnet id so subnet() resolves.
	assert.Equal(t, subnet, ruleB.Id.Data)

	uosA := a.UserOwnedStorageAccounts.Data[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountUserOwnedStorage)
	uosB := b.UserOwnedStorageAccounts.Data[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountUserOwnedStorage)
	assert.Equal(t, "client-a", uosA.IdentityClientId.Data)
	assert.Equal(t, "client-b", uosB.IdentityClientId.Data)
	assert.Equal(t, storage, uosB.Id.Data)

	niA := a.NetworkInjections.Data[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountNetworkInjection)
	niB := b.NetworkInjections.Data[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountNetworkInjection)
	assert.False(t, niA.UseMicrosoftManagedNetwork.Data)
	assert.True(t, niB.UseMicrosoftManagedNetwork.Data)
	assert.Equal(t, subnet, niB.Id.Data)
}

func testRaiPoliciesClient(t *testing.T, srv *httptest.Server) *armcognitiveservices.RaiPoliciesClient {
	t.Helper()
	client, err := armcognitiveservices.NewRaiPoliciesClient("sub-1", staticToken{}, &arm.ClientOptions{
		ClientOptions: policy.ClientOptions{
			Cloud: cloud.Configuration{
				Services: map[cloud.ServiceName]cloud.ServiceConfiguration{
					cloud.ResourceManager: {Endpoint: srv.URL, Audience: "https://management.azure.com"},
				},
			},
			Transport:                       srv.Client(),
			Retry:                           policy.RetryOptions{MaxRetries: -1},
			InsecureAllowCredentialWithHTTP: true,
		},
	})
	require.NoError(t, err)
	return client
}

func TestGetRaiPolicy(t *testing.T) {
	const policyPath = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/acct/raiPolicies/"

	t.Run("a system-managed policy is read by name", func(t *testing.T) {
		// Synthetic: shape of the documented Get response for a system-managed
		// policy; no target showed this.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != policyPath+"Microsoft.DefaultV2" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"` + policyPath + `Microsoft.DefaultV2","name":"Microsoft.DefaultV2","properties":{"type":"SystemManaged","mode":"Blocking","contentFilters":[{"name":"Jailbreak","blocking":true,"enabled":true,"source":"Prompt"},{"name":"Hate","severityThreshold":"Medium","blocking":true,"enabled":true,"source":"Completion"}]}}`))
		}))
		defer srv.Close()

		pol, err := getRaiPolicy(context.Background(), testRaiPoliciesClient(t, srv), "rg", "acct", "Microsoft.DefaultV2")
		require.NoError(t, err)
		require.NotNil(t, pol)
		assert.Equal(t, "Microsoft.DefaultV2", *pol.Name)
		assert.Equal(t, armcognitiveservices.RaiPolicyTypeSystemManaged, *pol.Properties.Type)
		require.Len(t, pol.Properties.ContentFilters, 2)
		assert.Equal(t, "Jailbreak", *pol.Properties.ContentFilters[0].Name)
		assert.Equal(t, armcognitiveservices.RaiPolicyContentSourcePrompt, *pol.Properties.ContentFilters[0].Source)
		assert.Equal(t, armcognitiveservices.ContentLevelMedium, *pol.Properties.ContentFilters[1].SeverityThreshold)
	})

	t.Run("an unknown name is null, not an error", func(t *testing.T) {
		// Synthetic: ARM 404 for a policy the account does not have; no target showed this.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"NotFound","message":"not found"}}`))
		}))
		defer srv.Close()

		pol, err := getRaiPolicy(context.Background(), testRaiPoliciesClient(t, srv), "rg", "acct", "missing")
		require.NoError(t, err)
		assert.Nil(t, pol)
	})

	t.Run("a refused read is an access-denied error", func(t *testing.T) {
		// Synthetic: ARM 403 AuthorizationFailed; no target showed this.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"AuthorizationFailed","message":"denied"}}`))
		}))
		defer srv.Close()

		pol, err := getRaiPolicy(context.Background(), testRaiPoliciesClient(t, srv), "rg", "acct", "Microsoft.DefaultV2")
		require.Error(t, err)
		assert.True(t, isAzureAccessDenied(err))
		assert.Nil(t, pol)
	})
}

func TestRaiPolicyToMql(t *testing.T) {
	const policyId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/raiPolicies/p"
	// Synthetic: documented 2026-11-01 policy shape, plus a customTopics key an
	// older api-version returned; no target showed this.
	var pol armcognitiveservices.RaiPolicy
	require.NoError(t, pol.UnmarshalJSON([]byte(`{"id":"`+policyId+`","name":"p","properties":{"mode":"Blocking","type":"UserManaged",
		"contentFilters":[{"name":"Hate","source":"Prompt","enabled":true,"blocking":true,"action":"HITL"},{"name":"Violence","source":"Completion","enabled":true}],
		"customTopics":[{"topicName":"t","source":"Prompt","blocking":true}],
		"safetyProviders":[{"safetyProviderName":"acme","source":"PreToolCall","blocking":true}],
		"egressPolicy":{"defaultAction":"Deny","mode":"Audit","rules":[{"name":"allow-openai","ruleType":"Fqdn","match":{"host":"*.openai.com"},"action":{"actionType":"Allow"}},{"name":"proxy","ruleType":"Fqdn","match":{"host":"api.example.invalid","path":"/v1/*"},"action":{"actionType":"Rewrite","rewrite":{"scheme":"https","host":"proxy.example.invalid"}}}]}}}`)))

	got, err := raiPolicyToMql(cacheIDTestRuntime(), &pol)
	require.NoError(t, err)

	// customTopics is no longer read from the response, whatever it carries.
	assert.Empty(t, got.CustomTopics.Data)

	require.Len(t, got.ContentFilters.Data, 2)
	hate := got.ContentFilters.Data[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiPolicyContentFilter)
	assert.Equal(t, "HITL", hate.Action.Data)
	violence := got.ContentFilters.Data[1].(*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiPolicyContentFilter)
	assert.NotZero(t, violence.Action.State&plugin.StateIsNull)

	require.Len(t, got.SafetyProviders.Data, 1)
	sp := got.SafetyProviders.Data[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiPolicySafetyProvider)
	assert.Equal(t, "acme", sp.SafetyProviderName.Data)
	assert.Equal(t, "PreToolCall", sp.Source.Data)
	assert.True(t, sp.Blocking.Data)

	assert.Equal(t, "Deny", got.EgressDefaultAction.Data)
	assert.Equal(t, "Audit", got.EgressMode.Data)
	require.Len(t, got.EgressRules.Data, 2)
	allow := got.EgressRules.Data[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiPolicyEgressRule)
	assert.Equal(t, "Allow", allow.ActionType.Data)
	assert.Equal(t, "*.openai.com", allow.MatchHost.Data)
	assert.NotZero(t, allow.MatchPath.State&plugin.StateIsNull)
	proxy := got.EgressRules.Data[1].(*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiPolicyEgressRule)
	assert.Equal(t, "Rewrite", proxy.ActionType.Data)
	assert.Equal(t, "https", proxy.RewriteScheme.Data)
	assert.Equal(t, "proxy.example.invalid", proxy.RewriteHost.Data)
	assert.Equal(t, "/v1/*", proxy.MatchPath.Data)
}

func TestRaiPolicyToMqlWithoutEgressPolicy(t *testing.T) {
	// Synthetic: a policy without an egress policy reports null, not "Allow"; no target showed this.
	got, err := raiPolicyToMql(cacheIDTestRuntime(), &armcognitiveservices.RaiPolicy{
		ID:         to.Ptr("/subscriptions/s/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/raiPolicies/plain"),
		Properties: &armcognitiveservices.RaiPolicyProperties{},
	})
	require.NoError(t, err)
	assert.NotZero(t, got.EgressDefaultAction.State&plugin.StateIsNull)
	assert.NotZero(t, got.EgressMode.State&plugin.StateIsNull)
	assert.Empty(t, got.EgressRules.Data)
}

func TestCognitiveServicesTrustedSourcesToMql(t *testing.T) {
	// Synthetic: two accounts that read certificates from different vaults; no target showed this.
	runtime := azureTestRuntime()
	source := func(account, vault, secret string) *mqlAzureSubscriptionCognitiveServicesServiceAccountTrustedCertificateSource {
		res, err := cognitiveServicesTrustedSourcesToMql(runtime, account, []*armcognitiveservices.TrustedCertificateSource{{
			Type:                        to.Ptr(armcognitiveservices.TrustedCertificateSourceTypeAzureKeyVault),
			ResourceID:                  &vault,
			CertificateBundleReferences: []*armcognitiveservices.CertificateBundleReference{nil, {SecretName: &secret}},
		}})
		require.NoError(t, err)
		require.Len(t, res, 1)
		return res[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountTrustedCertificateSource)
	}
	a, b := source("a", "vault-a", "ca-a"), source("b", "vault-b", "ca-b")
	assert.Equal(t, "AzureKeyVault", a.Type.Data)
	assert.Equal(t, []any{"ca-a"}, a.SecretNames.Data)
	assert.Equal(t, []any{"ca-b"}, b.SecretNames.Data)
	assert.Equal(t, "vault-b", b.cacheVaultID)
}

func TestCognitiveServicesDeploymentRoutingModels(t *testing.T) {
	// Synthetic: a model router limited to two versions of one model; no target showed this.
	res, err := cognitiveServicesDeploymentToMql(azureTestRuntime(), &armcognitiveservices.Deployment{
		ID: to.Ptr("/subscriptions/s/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/deployments/router"),
		Properties: &armcognitiveservices.DeploymentProperties{Routing: &armcognitiveservices.DeploymentRouting{
			Models: []*armcognitiveservices.DeploymentModel{{Name: to.Ptr("m"), Version: to.Ptr("1")}, nil, {Name: to.Ptr("m"), Version: to.Ptr("2")}},
		}},
	})
	require.NoError(t, err)
	require.Len(t, res.RoutingModels.Data, 2)
	assert.Equal(t, "1", res.RoutingModels.Data[0].(*mqlAzureSubscriptionCognitiveServicesServiceAccountDeploymentRoutingModel).Version.Data)
	assert.Equal(t, "2", res.RoutingModels.Data[1].(*mqlAzureSubscriptionCognitiveServicesServiceAccountDeploymentRoutingModel).Version.Data)
}
