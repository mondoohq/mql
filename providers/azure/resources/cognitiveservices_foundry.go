// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/cognitiveservices/armcognitiveservices/v4"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

// enumDataPtr maps an optional SDK string enum to a string field, keeping an
// absent value null rather than reporting it as an empty string.
func enumDataPtr[T ~string](v *T) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.StringData(string(*v))
}

// intDataPtr32 maps an optional int32 to an int field, null when absent.
func intDataPtr32(v *int32) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.IntData(int64(*v))
}

// ptrStrSlice turns an SDK []*string into a list, dropping nil entries.
func ptrStrSlice(in []*string) []any {
	res := make([]any, 0, len(in))
	for _, s := range in {
		if s != nil {
			res = append(res, *s)
		}
	}
	return res
}

// listCognitiveFoundry walks a pager for the Foundry surfaces of an account or
// project (agent applications, managed networks, tool labels, ...). These are
// newer than the accounts they hang off, so an account that predates them or a
// kind that does not support them answers 404 or 400; that is an empty list,
// not a failure. A refused read (403) is reported through refusedCollection,
// which yields null (or a Forbidden error with structured errors) for this
// field only and leaves the rest of the account readable.
func listCognitiveFoundry[P, I any](
	field *plugin.TValue[[]any],
	permission, what string,
	p pager[P],
	pageItems func(P) []*I,
	create func(*I) (plugin.Resource, error),
) ([]any, error) {
	res := []any{}
	for p.More() {
		ctx, cancel := context.WithTimeout(context.Background(), listPagerTimeout)
		page, err := p.NextPage(ctx)
		cancel()
		if err != nil {
			if len(res) > 0 {
				return nil, errors.New("could not read all " + what + ": " + err.Error())
			}
			if isAzureAccessDenied(err) {
				return refusedCollection(field, err, permission)
			}
			if isAzureNotFoundOrBadRequest(err) {
				log.Debug().Err(err).Str("collection", what).Msg("cognitive services surface is not available here, reporting an empty list")
				return []any{}, nil
			}
			return nil, err
		}
		for _, item := range pageItems(page) {
			if item == nil {
				continue
			}
			r, err := create(item)
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func cognitiveClientOptions(conn *connection.AzureConnection) *arm.ClientOptions {
	return &arm.ClientOptions{ClientOptions: conn.ClientOptions()}
}

// --- RAI external safety providers (subscription scope) ---

func (a *mqlAzureSubscriptionCognitiveServicesService) raiExternalSafetyProviders() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	client, err := armcognitiveservices.NewRaiExternalSafetyProvidersClient(a.SubscriptionId.Data, conn.Token(), cognitiveClientOptions(conn))
	if err != nil {
		return nil, err
	}
	return listCognitiveFoundry(&a.RaiExternalSafetyProviders,
		"Microsoft.CognitiveServices/raiExternalSafetyProviders/read", "RAI external safety providers",
		client.NewListPager(nil),
		func(p armcognitiveservices.RaiExternalSafetyProvidersClientListResponse) []*armcognitiveservices.RaiExternalSafetyProviderSchema {
			return p.Value
		},
		func(sp *armcognitiveservices.RaiExternalSafetyProviderSchema) (plugin.Resource, error) {
			return raiExternalSafetyProviderToMql(a.MqlRuntime, sp)
		})
}

// raiExternalSafetyProviderSecretURI builds the Key Vault secret URI the
// provider's API key is read from; empty when either part is missing.
func raiExternalSafetyProviderSecretURI(vaultURI, secretName string) string {
	vaultURI = strings.TrimSuffix(strings.TrimSpace(vaultURI), "/")
	secretName = strings.TrimSpace(secretName)
	if vaultURI == "" || secretName == "" {
		return ""
	}
	return vaultURI + "/secrets/" + secretName
}

func raiExternalSafetyProviderToMql(runtime *plugin.Runtime, sp *armcognitiveservices.RaiExternalSafetyProviderSchema) (*mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider, error) {
	p := orZero(sp.Properties)
	res, err := CreateResource(runtime, "azure.subscription.cognitiveServicesService.raiExternalSafetyProvider", map[string]*llx.RawData{
		"id":              llx.StringDataPtr(sp.ID),
		"name":            llx.StringDataPtr(sp.Name),
		"providerId":      llx.StringDataPtr(p.ProviderID),
		"providerName":    llx.StringDataPtr(p.ProviderName),
		"mode":            llx.StringDataPtr(p.Mode),
		"url":             llx.StringDataPtr(p.URL),
		"keyVaultUri":     llx.StringDataPtr(p.KeyVaultURI),
		"secretName":      llx.StringDataPtr(p.SecretName),
		"managedIdentity": llx.StringDataPtr(p.ManagedIdentity),
		"createdAt":       llx.TimeDataPtr(p.CreatedAt),
		"lastModifiedAt":  llx.TimeDataPtr(p.LastModifiedAt),
		"tags":            llx.MapData(convert.PtrMapStrToInterface(sp.Tags), types.String),
		"etag":            llx.StringDataPtr(sp.Etag),
	})
	if err != nil {
		return nil, err
	}
	mqlSp := res.(*mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider)
	mqlSp.cacheSecretURI = raiExternalSafetyProviderSecretURI(convert.ToValue(p.KeyVaultURI), convert.ToValue(p.SecretName))
	sysData, err := convert.JsonToDict(sp.SystemData)
	if err != nil {
		return nil, err
	}
	mqlSp.cacheSystemData = sysData
	return mqlSp, nil
}

type mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProviderInternal struct {
	cacheSecretURI  string
	cacheSystemData any
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider) secret() (*mqlAzureSubscriptionKeyVaultServiceSecret, error) {
	if a.cacheSecretURI == "" {
		a.Secret.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newKeyVaultSecretResource(a.MqlRuntime, a.cacheSecretURI)
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

// --- RAI policy safety providers and egress rules ---

func raiSafetyProviderToMql(runtime *plugin.Runtime, pol *armcognitiveservices.RaiPolicy, idx int, sp *armcognitiveservices.SafetyProviderConfig) (*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiPolicySafetyProvider, error) {
	name := convert.ToValue(sp.SafetyProviderName)
	source := ""
	if sp.Source != nil {
		source = string(*sp.Source)
	}
	id := fmt.Sprintf("%s/safetyProvider/%s/%s", convert.ToValue(pol.ID), source, name)
	if name == "" {
		id = fmt.Sprintf("%s/safetyProvider/%d", convert.ToValue(pol.ID), idx)
	}
	res, err := CreateResource(runtime, "azure.subscription.cognitiveServicesService.account.raiPolicy.safetyProvider", map[string]*llx.RawData{
		"__id":               llx.StringData(id),
		"safetyProviderName": llx.StringData(name),
		"source":             llx.StringData(source),
		"blocking":           llx.BoolDataPtr(sp.Blocking),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiPolicySafetyProvider), nil
}

// findRaiExternalSafetyProvider picks the subscription's safety provider a
// policy names: by resource name first, then by provider name.
func findRaiExternalSafetyProvider(providers []any, name string) *mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider {
	if name == "" {
		return nil
	}
	var byProviderName *mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider
	for _, entry := range providers {
		sp, ok := entry.(*mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider)
		if !ok {
			continue
		}
		if strings.EqualFold(sp.Name.Data, name) {
			return sp
		}
		if byProviderName == nil && strings.EqualFold(sp.ProviderName.Data, name) {
			byProviderName = sp
		}
	}
	return byProviderName
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountRaiPolicySafetyProvider) provider() (*mqlAzureSubscriptionCognitiveServicesServiceRaiExternalSafetyProvider, error) {
	svc, err := NewResource(a.MqlRuntime, "azure.subscription.cognitiveServicesService", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	providers := svc.(*mqlAzureSubscriptionCognitiveServicesService).GetRaiExternalSafetyProviders()
	if providers.Error != nil {
		return nil, providers.Error
	}
	if sp := findRaiExternalSafetyProvider(providers.Data, a.SafetyProviderName.Data); sp != nil {
		return sp, nil
	}
	a.Provider.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// raiEgressHeaderTransforms maps an egress rule's header changes. A literal
// header value is write-only in the API and is never copied here, even if a
// response were to carry it.
func raiEgressHeaderTransforms(headers []*armcognitiveservices.RaiEgressHeaderTransform) []any {
	res := []any{}
	for _, h := range headers {
		if h == nil {
			continue
		}
		entry := map[string]any{}
		if h.Name != nil {
			entry["name"] = *h.Name
		}
		if h.Operation != nil {
			entry["operation"] = string(*h.Operation)
		}
		if ref := h.ValueRef; ref != nil {
			if s := ref.SecretRef; s != nil {
				if s.SecretID != nil {
					entry["secretId"] = *s.SecretID
				}
				if s.SecretKey != nil {
					entry["secretKey"] = *s.SecretKey
				}
				if s.Format != nil {
					entry["format"] = *s.Format
				}
			}
			if m := ref.ManagedIdentityRef; m != nil {
				if m.Resource != nil {
					entry["managedIdentityResource"] = *m.Resource
				}
				if m.Format != nil {
					entry["format"] = *m.Format
				}
			}
		}
		res = append(res, entry)
	}
	return res
}

func raiEgressRuleToMql(runtime *plugin.Runtime, pol *armcognitiveservices.RaiPolicy, idx int, r *armcognitiveservices.RaiEgressRule) (*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiPolicyEgressRule, error) {
	name := convert.ToValue(r.Name)
	id := fmt.Sprintf("%s/egressRule/%s", convert.ToValue(pol.ID), name)
	if name == "" {
		id = fmt.Sprintf("%s/egressRule/%d", convert.ToValue(pol.ID), idx)
	}
	args := map[string]*llx.RawData{
		"__id":             llx.StringData(id),
		"name":             llx.StringData(name),
		"description":      llx.StringDataPtr(r.Description),
		"ruleType":         enumDataPtr(r.RuleType),
		"actionType":       llx.NilData,
		"matchHost":        llx.NilData,
		"matchPath":        llx.NilData,
		"rewriteScheme":    llx.NilData,
		"rewriteHost":      llx.NilData,
		"rewritePath":      llx.NilData,
		"headerTransforms": llx.ArrayData([]any{}, types.Dict),
	}
	if m := r.Match; m != nil {
		args["matchHost"] = llx.StringDataPtr(m.Host)
		args["matchPath"] = llx.StringDataPtr(m.Path)
	}
	if act := r.Action; act != nil {
		args["actionType"] = enumDataPtr(act.ActionType)
		args["headerTransforms"] = llx.ArrayData(raiEgressHeaderTransforms(act.Headers), types.Dict)
		if rw := act.Rewrite; rw != nil {
			args["rewriteScheme"] = enumDataPtr(rw.Scheme)
			args["rewriteHost"] = llx.StringDataPtr(rw.Host)
			args["rewritePath"] = llx.StringDataPtr(rw.Path)
		}
	}
	res, err := CreateResource(runtime, "azure.subscription.cognitiveServicesService.account.raiPolicy.egressRule", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiPolicyEgressRule), nil
}

// --- Managed networks and outbound rules ---

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccount) managedNetworks() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	subscriptionId, resourceGroup, accountName, err := cognitiveServicesAccountScope(a.Id.Data)
	if err != nil {
		return nil, err
	}
	client, err := armcognitiveservices.NewManagedNetworkSettingsClient(subscriptionId, conn.Token(), cognitiveClientOptions(conn))
	if err != nil {
		return nil, err
	}
	return listCognitiveFoundry(&a.ManagedNetworks,
		"Microsoft.CognitiveServices/accounts/managedNetworks/read", "cognitive services managed networks",
		client.NewListPager(resourceGroup, accountName, nil),
		func(p armcognitiveservices.ManagedNetworkSettingsClientListResponse) []*armcognitiveservices.ManagedNetworkSettingsPropertiesBasicResource {
			return p.Value
		},
		func(mn *armcognitiveservices.ManagedNetworkSettingsPropertiesBasicResource) (plugin.Resource, error) {
			return managedNetworkToMql(a.MqlRuntime, mn)
		})
}

func managedNetworkToMql(runtime *plugin.Runtime, mn *armcognitiveservices.ManagedNetworkSettingsPropertiesBasicResource) (*mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetwork, error) {
	args := map[string]*llx.RawData{
		"id":                       llx.StringDataPtr(mn.ID),
		"name":                     llx.StringDataPtr(mn.Name),
		"isolationMode":            llx.NilData,
		"changeableIsolationModes": llx.ArrayData([]any{}, types.String),
		"kind":                     llx.NilData,
		"firewallSku":              llx.NilData,
		"firewallPublicIpAddress":  llx.NilData,
		"status":                   llx.NilData,
		"provisioningState":        llx.NilData,
		"networkId":                llx.NilData,
	}
	if p := mn.Properties; p != nil {
		args["provisioningState"] = enumDataPtr(p.ProvisioningState)
		if s := p.ManagedNetwork; s != nil {
			args["isolationMode"] = enumDataPtr(s.IsolationMode)
			modes := []any{}
			for _, m := range s.ChangeableIsolationModes {
				if m != nil {
					modes = append(modes, string(*m))
				}
			}
			args["changeableIsolationModes"] = llx.ArrayData(modes, types.String)
			args["kind"] = enumDataPtr(s.ManagedNetworkKind)
			args["firewallSku"] = enumDataPtr(s.FirewallSKU)
			args["firewallPublicIpAddress"] = llx.StringDataPtr(s.FirewallPublicIPAddress)
			args["networkId"] = llx.StringDataPtr(s.NetworkID)
			if s.Status != nil {
				args["status"] = enumDataPtr(s.Status.Status)
			}
			if p.ProvisioningState == nil {
				args["provisioningState"] = enumDataPtr(s.ProvisioningState)
			}
		}
	}
	res, err := CreateResource(runtime, "azure.subscription.cognitiveServicesService.account.managedNetwork", args)
	if err != nil {
		return nil, err
	}
	mqlMn := res.(*mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetwork)
	sysData, err := convert.JsonToDict(mn.SystemData)
	if err != nil {
		return nil, err
	}
	mqlMn.cacheSystemData = sysData
	return mqlMn, nil
}

type mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetworkInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetwork) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetwork) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetwork) outboundRules() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	client, err := armcognitiveservices.NewOutboundRuleClient(parsed.SubscriptionID, conn.Token(), cognitiveClientOptions(conn))
	if err != nil {
		return nil, err
	}
	return listCognitiveFoundry(&a.OutboundRules,
		"Microsoft.CognitiveServices/accounts/managedNetworks/outboundRules/read", "cognitive services managed network outbound rules",
		client.NewListPager(parsed.ResourceGroup, parsed.Path["accounts"], a.Name.Data, nil),
		func(p armcognitiveservices.OutboundRuleClientListResponse) []*armcognitiveservices.OutboundRuleBasicResource {
			return p.Value
		},
		func(r *armcognitiveservices.OutboundRuleBasicResource) (plugin.Resource, error) {
			return outboundRuleToMql(a.MqlRuntime, r)
		})
}

// outboundRuleArgs flattens the outbound rule union. The fields shared by every
// rule type come from the base OutboundRule; each type's destination lands in
// its own prefixed fields, and the fields of the other types stay null.
func outboundRuleArgs(r armcognitiveservices.OutboundRuleClassification) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"type":                             llx.NilData,
		"category":                         llx.NilData,
		"status":                           llx.NilData,
		"errorInformation":                 llx.NilData,
		"parentRuleNames":                  llx.ArrayData([]any{}, types.String),
		"fqdnDestination":                  llx.NilData,
		"privateEndpointServiceResourceId": llx.NilData,
		"privateEndpointSubresourceTarget": llx.NilData,
		"privateEndpointFqdns":             llx.ArrayData([]any{}, types.String),
		"serviceTag":                       llx.NilData,
		"serviceTagAddressPrefixes":        llx.ArrayData([]any{}, types.String),
		"serviceTagPortRanges":             llx.NilData,
		"serviceTagProtocol":               llx.NilData,
		"action":                           llx.NilData,
	}
	if r == nil {
		return args
	}
	if base := r.GetOutboundRule(); base != nil {
		args["type"] = enumDataPtr(base.Type)
		args["category"] = enumDataPtr(base.Category)
		args["status"] = enumDataPtr(base.Status)
		args["errorInformation"] = llx.StringDataPtr(base.ErrorInformation)
		args["parentRuleNames"] = llx.ArrayData(ptrStrSlice(base.ParentRuleNames), types.String)
	}
	switch rule := r.(type) {
	case *armcognitiveservices.FqdnOutboundRule:
		args["fqdnDestination"] = llx.StringDataPtr(rule.Destination)
	case *armcognitiveservices.PrivateEndpointOutboundRule:
		if d := rule.Destination; d != nil {
			args["privateEndpointServiceResourceId"] = llx.StringDataPtr(d.ServiceResourceID)
			args["privateEndpointSubresourceTarget"] = llx.StringDataPtr(d.SubresourceTarget)
		}
		args["privateEndpointFqdns"] = llx.ArrayData(ptrStrSlice(rule.Fqdns), types.String)
	case *armcognitiveservices.ServiceTagOutboundRule:
		if d := rule.Destination; d != nil {
			args["serviceTag"] = llx.StringDataPtr(d.ServiceTag)
			args["serviceTagAddressPrefixes"] = llx.ArrayData(ptrStrSlice(d.AddressPrefixes), types.String)
			args["serviceTagPortRanges"] = llx.StringDataPtr(d.PortRanges)
			args["serviceTagProtocol"] = llx.StringDataPtr(d.Protocol)
			args["action"] = enumDataPtr(d.Action)
		}
	}
	return args
}

func outboundRuleToMql(runtime *plugin.Runtime, r *armcognitiveservices.OutboundRuleBasicResource) (*mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetworkOutboundRule, error) {
	args := outboundRuleArgs(r.Properties)
	args["id"] = llx.StringDataPtr(r.ID)
	args["name"] = llx.StringDataPtr(r.Name)
	res, err := CreateResource(runtime, "azure.subscription.cognitiveServicesService.account.managedNetwork.outboundRule", args)
	if err != nil {
		return nil, err
	}
	mqlRule := res.(*mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetworkOutboundRule)
	sysData, err := convert.JsonToDict(r.SystemData)
	if err != nil {
		return nil, err
	}
	mqlRule.cacheSystemData = sysData
	return mqlRule, nil
}

type mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetworkOutboundRuleInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetworkOutboundRule) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountManagedNetworkOutboundRule) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

// --- RAI tool labels ---

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccount) raiToolLabels() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	subscriptionId, resourceGroup, accountName, err := cognitiveServicesAccountScope(a.Id.Data)
	if err != nil {
		return nil, err
	}
	client, err := armcognitiveservices.NewRaiToolLabelsClient(subscriptionId, conn.Token(), cognitiveClientOptions(conn))
	if err != nil {
		return nil, err
	}
	return listCognitiveFoundry(&a.RaiToolLabels,
		"Microsoft.CognitiveServices/accounts/raiToolLabels/read", "cognitive services RAI tool labels",
		client.NewListPager(resourceGroup, accountName, nil),
		func(p armcognitiveservices.RaiToolLabelsClientListResponse) []*armcognitiveservices.RaiToolLabel {
			return p.Value
		},
		func(l *armcognitiveservices.RaiToolLabel) (plugin.Resource, error) {
			return raiToolLabelToMql(a.MqlRuntime, a.Id.Data, l)
		})
}

func raiToolLabelToMql(runtime *plugin.Runtime, accountId string, l *armcognitiveservices.RaiToolLabel) (*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiToolLabel, error) {
	labelId := convert.ToValue(l.ID)
	p := orZero(l.Properties)
	accountLabels := map[string]any{}
	if p.AccountScope != nil {
		accountLabels = convert.PtrMapStrToInterface(p.AccountScope.LabelValues)
	}
	scopes := []any{}
	for i, ps := range p.ProjectScopes {
		if ps == nil {
			continue
		}
		project := convert.ToValue(ps.Project)
		scopeId := labelId + "/projectScopes/" + project
		if project == "" {
			scopeId = labelId + "/projectScopes/" + strconv.Itoa(i)
		}
		res, err := CreateResource(runtime, "azure.subscription.cognitiveServicesService.account.raiToolLabel.projectScope", map[string]*llx.RawData{
			"__id":   llx.StringData(scopeId),
			"labels": llx.MapData(convert.PtrMapStrToInterface(ps.LabelValues), types.String),
		})
		if err != nil {
			return nil, err
		}
		scope := res.(*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiToolLabelProjectScope)
		scope.cacheAccountId = accountId
		scope.cacheProjectName = project
		scopes = append(scopes, scope)
	}
	res, err := CreateResource(runtime, "azure.subscription.cognitiveServicesService.account.raiToolLabel", map[string]*llx.RawData{
		"id":                 llx.StringData(labelId),
		"name":               llx.StringDataPtr(l.Name),
		"toolConnectionName": llx.StringDataPtr(p.ToolConnectionName),
		"accountLabels":      llx.MapData(accountLabels, types.String),
		"projectScopes":      llx.ArrayData(scopes, types.Resource("azure.subscription.cognitiveServicesService.account.raiToolLabel.projectScope")),
		"tags":               llx.MapData(convert.PtrMapStrToInterface(l.Tags), types.String),
		"etag":               llx.StringDataPtr(l.Etag),
	})
	if err != nil {
		return nil, err
	}
	mqlLabel := res.(*mqlAzureSubscriptionCognitiveServicesServiceAccountRaiToolLabel)
	sysData, err := convert.JsonToDict(l.SystemData)
	if err != nil {
		return nil, err
	}
	mqlLabel.cacheSystemData = sysData
	return mqlLabel, nil
}

type mqlAzureSubscriptionCognitiveServicesServiceAccountRaiToolLabelInternal struct {
	cacheSystemData any
}

type mqlAzureSubscriptionCognitiveServicesServiceAccountRaiToolLabelProjectScopeInternal struct {
	cacheAccountId   string
	cacheProjectName string
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountRaiToolLabel) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountRaiToolLabel) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountRaiToolLabelProjectScope) project() (*mqlAzureSubscriptionCognitiveServicesServiceAccountProject, error) {
	if a.cacheAccountId == "" || a.cacheProjectName == "" {
		a.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	mqlAccount, err := NewResource(a.MqlRuntime, "azure.subscription.cognitiveServicesService.account",
		map[string]*llx.RawData{"id": llx.StringData(a.cacheAccountId)})
	if err != nil {
		return nil, err
	}
	projects := mqlAccount.(*mqlAzureSubscriptionCognitiveServicesServiceAccount).GetProjects()
	if projects.Error != nil {
		return nil, projects.Error
	}
	for _, entry := range projects.Data {
		if proj, ok := entry.(*mqlAzureSubscriptionCognitiveServicesServiceAccountProject); ok && strings.EqualFold(proj.Name.Data, a.cacheProjectName) {
			return proj, nil
		}
	}
	a.Project.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// --- Agent applications and agent deployments ---

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountProject) agentApplications() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	client, err := armcognitiveservices.NewAgentApplicationsClient(parsed.SubscriptionID, conn.Token(), cognitiveClientOptions(conn))
	if err != nil {
		return nil, err
	}
	return listCognitiveFoundry(&a.AgentApplications,
		"Microsoft.CognitiveServices/accounts/projects/applications/read", "cognitive services agent applications",
		client.NewListPager(parsed.ResourceGroup, parsed.Path["accounts"], parsed.Path["projects"], nil),
		func(p armcognitiveservices.AgentApplicationsClientListResponse) []*armcognitiveservices.AgentApplication {
			return p.Value
		},
		func(app *armcognitiveservices.AgentApplication) (plugin.Resource, error) {
			return agentApplicationToMql(a.MqlRuntime, app)
		})
}

// agentAuthorizationScheme reads the scheme off the authorization policy
// union. Every variant carries it in the base type, so the variant itself does
// not need to be inspected.
func agentAuthorizationScheme(p armcognitiveservices.ApplicationAuthorizationPolicyClassification) *llx.RawData {
	if p == nil {
		return llx.NilData
	}
	base := p.GetApplicationAuthorizationPolicy()
	if base == nil {
		return llx.NilData
	}
	return enumDataPtr(base.Type)
}

func agentReferences(refs []*armcognitiveservices.AgentReferenceProperties) []any {
	res := []any{}
	for _, r := range refs {
		if r == nil {
			continue
		}
		entry := map[string]any{}
		if r.AgentID != nil {
			entry["agentId"] = *r.AgentID
		}
		if r.AgentName != nil {
			entry["agentName"] = *r.AgentName
		}
		res = append(res, entry)
	}
	return res
}

func versionedAgentReferences(refs []*armcognitiveservices.VersionedAgentReference) []any {
	res := []any{}
	for _, r := range refs {
		if r == nil {
			continue
		}
		entry := map[string]any{}
		if r.AgentID != nil {
			entry["agentId"] = *r.AgentID
		}
		if r.AgentName != nil {
			entry["agentName"] = *r.AgentName
		}
		if r.AgentVersion != nil {
			entry["agentVersion"] = *r.AgentVersion
		}
		res = append(res, entry)
	}
	return res
}

func agentProtocols(protocols []*armcognitiveservices.AgentProtocolVersion) []any {
	res := []any{}
	seen := map[string]bool{}
	for _, p := range protocols {
		if p == nil || p.Protocol == nil {
			continue
		}
		name := string(*p.Protocol)
		if seen[name] {
			continue
		}
		seen[name] = true
		res = append(res, name)
	}
	return res
}

func agentApplicationToMql(runtime *plugin.Runtime, app *armcognitiveservices.AgentApplication) (*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplication, error) {
	appId := convert.ToValue(app.ID)
	p := orZero(app.Properties)

	trafficProtocol := llx.NilData
	rules := []any{}
	if tp := p.TrafficRoutingPolicy; tp != nil {
		trafficProtocol = enumDataPtr(tp.Protocol)
		for i, r := range tp.Rules {
			if r == nil {
				continue
			}
			ruleId := convert.ToValue(r.RuleID)
			key := appId + "/trafficRoutingRules/" + ruleId
			if ruleId == "" {
				key = appId + "/trafficRoutingRules/" + strconv.Itoa(i)
			}
			res, err := CreateResource(runtime, "azure.subscription.cognitiveServicesService.account.project.agentApplication.trafficRoutingRule", map[string]*llx.RawData{
				"__id":              llx.StringData(key),
				"ruleId":            llx.StringData(ruleId),
				"description":       llx.StringDataPtr(r.Description),
				"trafficPercentage": intDataPtr32(r.TrafficPercentage),
			})
			if err != nil {
				return nil, err
			}
			rule := res.(*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationTrafficRoutingRule)
			rule.cacheDeploymentId = convert.ToValue(r.DeploymentID)
			rules = append(rules, rule)
		}
	}

	res, err := CreateResource(runtime, "azure.subscription.cognitiveServicesService.account.project.agentApplication", map[string]*llx.RawData{
		"id":                     llx.StringData(appId),
		"name":                   llx.StringDataPtr(app.Name),
		"displayName":            llx.StringDataPtr(p.DisplayName),
		"description":            llx.StringDataPtr(p.Description),
		"baseUrl":                llx.StringDataPtr(p.BaseURL),
		"isEnabled":              llx.BoolDataPtr(p.IsEnabled),
		"provisioningState":      enumDataPtr(p.ProvisioningState),
		"authorizationScheme":    agentAuthorizationScheme(p.AuthorizationPolicy),
		"agents":                 llx.ArrayData(agentReferences(p.Agents), types.Dict),
		"trafficRoutingProtocol": trafficProtocol,
		"trafficRoutingRules":    llx.ArrayData(rules, types.Resource("azure.subscription.cognitiveServicesService.account.project.agentApplication.trafficRoutingRule")),
		"tags":                   llx.MapData(convert.PtrMapStrToInterface(p.Tags), types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlApp := res.(*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplication)
	mqlApp.cacheDefaultInstanceIdentity = p.DefaultInstanceIdentity
	mqlApp.cacheAgentIdentityBlueprint = p.AgentIdentityBlueprint
	for _, r := range rules {
		r.(*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationTrafficRoutingRule).cacheApp = mqlApp
	}
	sysData, err := convert.JsonToDict(app.SystemData)
	if err != nil {
		return nil, err
	}
	mqlApp.cacheSystemData = sysData
	return mqlApp, nil
}

type mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationInternal struct {
	cacheSystemData              any
	cacheDefaultInstanceIdentity *armcognitiveservices.AssignedIdentity
	cacheAgentIdentityBlueprint  *armcognitiveservices.AssignedIdentity
}

type mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationTrafficRoutingRuleInternal struct {
	cacheDeploymentId string
	cacheApp          *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplication
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplication) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplication) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func agentIdentityArgs(key string, ident *armcognitiveservices.AssignedIdentity) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":              llx.StringData(key),
		"kind":              enumDataPtr(ident.Kind),
		"managementType":    enumDataPtr(ident.Type),
		"principalId":       llx.StringDataPtr(ident.PrincipalID),
		"clientId":          llx.StringDataPtr(ident.ClientID),
		"tenantId":          llx.StringDataPtr(ident.TenantID),
		"subject":           llx.StringDataPtr(ident.Subject),
		"provisioningState": enumDataPtr(ident.ProvisioningState),
	}
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplication) agentIdentity(role string, ident *armcognitiveservices.AssignedIdentity, field *plugin.TValue[*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationAgentIdentity]) (*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationAgentIdentity, error) {
	if ident == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(a.MqlRuntime, "azure.subscription.cognitiveServicesService.account.project.agentApplication.agentIdentity",
		agentIdentityArgs(a.Id.Data+"/"+role, ident))
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationAgentIdentity), nil
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplication) defaultInstanceIdentity() (*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationAgentIdentity, error) {
	return a.agentIdentity("defaultInstanceIdentity", a.cacheDefaultInstanceIdentity, &a.DefaultInstanceIdentity)
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplication) agentIdentityBlueprint() (*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationAgentIdentity, error) {
	return a.agentIdentity("agentIdentityBlueprint", a.cacheAgentIdentityBlueprint, &a.AgentIdentityBlueprint)
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplication) deployments() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	client, err := armcognitiveservices.NewAgentDeploymentsClient(parsed.SubscriptionID, conn.Token(), cognitiveClientOptions(conn))
	if err != nil {
		return nil, err
	}
	return listCognitiveFoundry(&a.Deployments,
		"Microsoft.CognitiveServices/accounts/projects/applications/agentDeployments/read", "cognitive services agent deployments",
		client.NewListPager(parsed.ResourceGroup, parsed.Path["accounts"], parsed.Path["projects"], a.Name.Data, nil),
		func(p armcognitiveservices.AgentDeploymentsClientListResponse) []*armcognitiveservices.AgentDeployment {
			return p.Value
		},
		func(d *armcognitiveservices.AgentDeployment) (plugin.Resource, error) {
			return agentDeploymentToMql(a.MqlRuntime, d)
		})
}

// agentDeploymentArgs flattens the agent deployment union. Replica bounds only
// exist on hosted deployments and stay null for the other types.
func agentDeploymentArgs(props armcognitiveservices.AgentDeploymentPropertiesClassification) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"deploymentId":      llx.NilData,
		"displayName":       llx.NilData,
		"description":       llx.NilData,
		"deploymentType":    llx.NilData,
		"state":             llx.NilData,
		"provisioningState": llx.NilData,
		"protocols":         llx.ArrayData([]any{}, types.String),
		"agents":            llx.ArrayData([]any{}, types.Dict),
		"minReplicas":       llx.NilData,
		"maxReplicas":       llx.NilData,
		"tags":              llx.MapData(map[string]any{}, types.String),
	}
	if props == nil {
		return args
	}
	if p := props.GetAgentDeploymentProperties(); p != nil {
		args["deploymentId"] = llx.StringDataPtr(p.DeploymentID)
		args["displayName"] = llx.StringDataPtr(p.DisplayName)
		args["description"] = llx.StringDataPtr(p.Description)
		args["deploymentType"] = enumDataPtr(p.DeploymentType)
		args["state"] = enumDataPtr(p.State)
		args["provisioningState"] = enumDataPtr(p.ProvisioningState)
		args["protocols"] = llx.ArrayData(agentProtocols(p.Protocols), types.String)
		args["agents"] = llx.ArrayData(versionedAgentReferences(p.Agents), types.Dict)
		args["tags"] = llx.MapData(convert.PtrMapStrToInterface(p.Tags), types.String)
	}
	if hosted, ok := props.(*armcognitiveservices.HostedAgentDeployment); ok {
		args["minReplicas"] = intDataPtr32(hosted.MinReplicas)
		args["maxReplicas"] = intDataPtr32(hosted.MaxReplicas)
	}
	return args
}

func agentDeploymentToMql(runtime *plugin.Runtime, d *armcognitiveservices.AgentDeployment) (*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeployment, error) {
	args := agentDeploymentArgs(d.Properties)
	args["id"] = llx.StringDataPtr(d.ID)
	args["name"] = llx.StringDataPtr(d.Name)
	res, err := CreateResource(runtime, "azure.subscription.cognitiveServicesService.account.project.agentApplication.deployment", args)
	if err != nil {
		return nil, err
	}
	mqlDep := res.(*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeployment)
	sysData, err := convert.JsonToDict(d.SystemData)
	if err != nil {
		return nil, err
	}
	mqlDep.cacheSystemData = sysData
	return mqlDep, nil
}

type mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeploymentInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeployment) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeployment) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

// findAgentDeployment picks the deployment a traffic routing rule points at.
// Rules name the deployment by its deploymentId property; the resource name is
// accepted as a fallback.
func findAgentDeployment(deployments []any, deploymentId string) *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeployment {
	if deploymentId == "" {
		return nil
	}
	var byName *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeployment
	for _, entry := range deployments {
		dep, ok := entry.(*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeployment)
		if !ok {
			continue
		}
		if dep.DeploymentId.Data == deploymentId {
			return dep
		}
		if byName == nil && dep.Name.Data == deploymentId {
			byName = dep
		}
	}
	return byName
}

func (a *mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationTrafficRoutingRule) deployment() (*mqlAzureSubscriptionCognitiveServicesServiceAccountProjectAgentApplicationDeployment, error) {
	if a.cacheApp == nil || a.cacheDeploymentId == "" {
		a.Deployment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	deployments := a.cacheApp.GetDeployments()
	if deployments.Error != nil {
		return nil, deployments.Error
	}
	if dep := findAgentDeployment(deployments.Data, a.cacheDeploymentId); dep != nil {
		return dep, nil
	}
	a.Deployment.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
