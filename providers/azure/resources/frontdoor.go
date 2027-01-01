// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"maps"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/cdn/armcdn/v4"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAzureSubscriptionFrontDoorService) id() (string, error) {
	return "azure.subscription.frontDoor/" + a.SubscriptionId.Data, nil
}

func initAzureSubscriptionFrontDoorService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	conn, ok := runtime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	args["subscriptionId"] = llx.StringData(conn.SubId())
	return args, nil, nil
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfile) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileEndpoint) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileCustomDomain) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileOriginGroup) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileOriginGroupOrigin) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileSecurityPolicy) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfile) securityPolicies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()
	token := conn.Token()

	resourceID, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	profileName := a.Name.Data

	client, err := armcdn.NewSecurityPoliciesClient(resourceID.SubscriptionID, token, &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListByProfilePager(resourceID.ResourceGroup, profileName, nil)
	var res []any

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureNotConfigured(err) {
				log.Warn().Err(err).Msg("could not list azure securityPolicies, returning partial results")
				return res, nil
			}
			return nil, err
		}
		for _, sp := range page.Value {
			if sp == nil {
				continue
			}

			var policyType, wafPolicyId, provisioningState string
			associations := []any{}
			var appliesToProfile *bool
			if props := sp.Properties; props != nil {
				if props.ProvisioningState != nil {
					provisioningState = string(*props.ProvisioningState)
				}
				if params := props.Parameters; params != nil {
					if base := params.GetSecurityPolicyPropertiesParameters(); base != nil && base.Type != nil {
						policyType = string(*base.Type)
					}
					if waf, ok := params.(*armcdn.SecurityPolicyWebApplicationFirewallParameters); ok && waf != nil {
						appliesToProfile = waf.IsProfileLevel
						// TODO: expose wafPolicyId as a typed reference (e.g. a frontDoorWebApplicationFirewallPolicy
						// resource) once a Front Door WAF policy resource is modeled in this provider; ARM ID for now.
						if waf.WafPolicy != nil && waf.WafPolicy.ID != nil {
							wafPolicyId = *waf.WafPolicy.ID
						}
						for _, assoc := range waf.Associations {
							if assoc == nil {
								continue
							}
							d, err := convert.JsonToDict(assoc)
							if err != nil {
								return nil, err
							}
							associations = append(associations, d)
						}
					}
				}
			}

			mqlSp, err := CreateResource(a.MqlRuntime, "azure.subscription.frontDoorService.profile.securityPolicy", map[string]*llx.RawData{
				"id":                llx.StringDataPtr(sp.ID),
				"name":              llx.StringDataPtr(sp.Name),
				"policyType":        llx.StringData(policyType),
				"wafPolicyId":       llx.StringData(wafPolicyId),
				"associations":      llx.ArrayData(associations, types.Dict),
				"appliesToProfile":  llx.BoolDataPtr(appliesToProfile),
				"provisioningState": llx.StringData(provisioningState),
			})
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(sp.SystemData)
			if err != nil {
				return nil, err
			}
			mqlSp.(*mqlAzureSubscriptionFrontDoorServiceProfileSecurityPolicy).cacheSystemData = sysData
			res = append(res, mqlSp)
		}
	}

	return res, nil
}

func (a *mqlAzureSubscriptionFrontDoorService) profiles() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()
	token := conn.Token()
	subId := a.SubscriptionId.Data

	client, err := armcdn.NewProfilesClient(subId, token, &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListPager(nil)
	var res []any

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, profile := range page.Value {
			if profile == nil {
				continue
			}

			sku, err := convert.JsonToDict(profile.SKU)
			if err != nil {
				return nil, err
			}

			var provisioningState, frontDoorId, resourceState string
			if profile.Properties != nil {
				if profile.Properties.ProvisioningState != nil {
					provisioningState = string(*profile.Properties.ProvisioningState)
				}
				if profile.Properties.FrontDoorID != nil {
					frontDoorId = *profile.Properties.FrontDoorID
				}
				if profile.Properties.ResourceState != nil {
					resourceState = string(*profile.Properties.ResourceState)
				}
			}

			profileArgs := map[string]*llx.RawData{
				"id":                llx.StringDataPtr(profile.ID),
				"name":              llx.StringDataPtr(profile.Name),
				"location":          llx.StringDataPtr(profile.Location),
				"tags":              llx.MapData(convert.PtrMapStrToInterface(profile.Tags), types.String),
				"sku":               llx.DictData(sku),
				"kind":              llx.StringDataPtr(profile.Kind),
				"provisioningState": llx.StringData(provisioningState),
				"frontDoorId":       llx.StringData(frontDoorId),
				"resourceState":     llx.StringData(resourceState),
			}
			if err := setSkuData(a.MqlRuntime, profileArgs, skuName(orZero(profile.SKU).Name)); err != nil {
				return nil, err
			}

			mqlProfile, err := CreateResource(a.MqlRuntime, "azure.subscription.frontDoorService.profile", profileArgs)
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(profile.SystemData)
			if err != nil {
				return nil, err
			}
			mqlProfile.(*mqlAzureSubscriptionFrontDoorServiceProfile).cacheSystemData = sysData
			res = append(res, mqlProfile)
		}
	}

	return res, nil
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfile) endpoints() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()
	token := conn.Token()
	id := a.Id.Data

	resourceID, err := ParseResourceID(id)
	if err != nil {
		return nil, err
	}

	profileName := a.Name.Data

	client, err := armcdn.NewAFDEndpointsClient(resourceID.SubscriptionID, token, &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListByProfilePager(resourceID.ResourceGroup, profileName, nil)
	var res []any

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, ep := range page.Value {
			if ep == nil {
				continue
			}

			var hostName, enabledState, provisioningState string
			if ep.Properties != nil {
				if ep.Properties.HostName != nil {
					hostName = *ep.Properties.HostName
				}
				if ep.Properties.EnabledState != nil {
					enabledState = string(*ep.Properties.EnabledState)
				}
				if ep.Properties.ProvisioningState != nil {
					provisioningState = string(*ep.Properties.ProvisioningState)
				}
			}

			mqlEp, err := CreateResource(a.MqlRuntime, "azure.subscription.frontDoorService.profile.endpoint", map[string]*llx.RawData{
				"id":                llx.StringDataPtr(ep.ID),
				"name":              llx.StringDataPtr(ep.Name),
				"location":          llx.StringDataPtr(ep.Location),
				"tags":              llx.MapData(convert.PtrMapStrToInterface(ep.Tags), types.String),
				"hostName":          llx.StringData(hostName),
				"enabledState":      llx.StringData(enabledState),
				"mtlsEnforced":      llx.BoolDataPtr(enabledStatePtr(orZero(ep.Properties).EnforceMtls)),
				"provisioningState": llx.StringData(provisioningState),
			})
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(ep.SystemData)
			if err != nil {
				return nil, err
			}
			mqlEp.(*mqlAzureSubscriptionFrontDoorServiceProfileEndpoint).cacheSystemData = sysData
			res = append(res, mqlEp)
		}
	}

	return res, nil
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfile) customDomains() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()
	token := conn.Token()
	id := a.Id.Data

	resourceID, err := ParseResourceID(id)
	if err != nil {
		return nil, err
	}

	profileName := a.Name.Data

	client, err := armcdn.NewAFDCustomDomainsClient(resourceID.SubscriptionID, token, &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListByProfilePager(resourceID.ResourceGroup, profileName, nil)
	var res []any

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, cd := range page.Value {
			if cd == nil {
				continue
			}

			var hostName, validationState, provisioningState string
			var tlsSettings *armcdn.AFDDomainHTTPSParameters
			if cd.Properties != nil {
				if cd.Properties.HostName != nil {
					hostName = *cd.Properties.HostName
				}
				if cd.Properties.DomainValidationState != nil {
					validationState = string(*cd.Properties.DomainValidationState)
				}
				if cd.Properties.ProvisioningState != nil {
					provisioningState = string(*cd.Properties.ProvisioningState)
				}
				tlsSettings = cd.Properties.TLSSettings
			}

			args := afdCustomDomainTLSArgs(tlsSettings)
			maps.Copy(args, afdCustomDomainMTLSArgs(orZero(cd.Properties).MtlsSettings))
			args["id"] = llx.StringDataPtr(cd.ID)
			args["name"] = llx.StringDataPtr(cd.Name)
			args["hostName"] = llx.StringData(hostName)
			args["validationState"] = llx.StringData(validationState)
			args["provisioningState"] = llx.StringData(provisioningState)
			mqlCd, err := CreateResource(a.MqlRuntime, "azure.subscription.frontDoorService.profile.customDomain", args)
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(cd.SystemData)
			if err != nil {
				return nil, err
			}
			mqlCd.(*mqlAzureSubscriptionFrontDoorServiceProfileCustomDomain).cacheSystemData = sysData
			res = append(res, mqlCd)
		}
	}

	return res, nil
}

// afdCustomDomainTLSArgs maps a custom domain's HTTPS settings to the
// customDomain tls* fields. Absent settings read as empty strings and lists.
func afdCustomDomainTLSArgs(tls *armcdn.AFDDomainHTTPSParameters) map[string]*llx.RawData {
	var minVersion, certType, cipherSuiteSetType, serverGroupPolicy string
	suites12, suites13, serverGroups := []any{}, []any{}, []any{}
	if tls != nil {
		minVersion = enumString(tls.MinimumTLSVersion)
		certType = enumString(tls.CertificateType)
		cipherSuiteSetType = enumString(tls.CipherSuiteSetType)
		serverGroupPolicy = enumString(tls.ServerTLSGroupPolicy)
		serverGroups = enumSliceToInterface(tls.ServerTLSGroups)
		if tls.CustomizedCipherSuiteSet != nil {
			suites12 = enumSliceToInterface(tls.CustomizedCipherSuiteSet.CipherSuiteSetForTls12)
			suites13 = enumSliceToInterface(tls.CustomizedCipherSuiteSet.CipherSuiteSetForTls13)
		}
	}
	return map[string]*llx.RawData{
		"tlsMinimumVersion":              llx.StringData(minVersion),
		"tlsCertificateType":             llx.StringData(certType),
		"tlsCipherSuiteSetType":          llx.StringData(cipherSuiteSetType),
		"tlsCustomizedCipherSuitesTls12": llx.ArrayData(suites12, types.String),
		"tlsCustomizedCipherSuitesTls13": llx.ArrayData(suites13, types.String),
		"tlsServerGroupPolicy":           llx.StringData(serverGroupPolicy),
		"tlsServerGroups":                llx.ArrayData(serverGroups, types.String),
	}
}

// afdCustomDomainMTLSArgs maps a custom domain's client certificate settings to
// the customDomain mtls* fields. The scenario selects the SDK type, and the two
// scenarios in which the origin validates the certificate carry nothing else.
func afdCustomDomainMTLSArgs(mtls armcdn.AFDDomainMTLSParametersClassification) map[string]*llx.RawData {
	var scenario, revocationCheck *string
	fqdns, secretIds := []any{}, []any{}
	if mtls != nil {
		scenario = stringEnumPtr(orZero(mtls.GetAFDDomainMTLSParameters()).Scenario)
	}
	var secrets []*armcdn.ResourceReference
	switch m := mtls.(type) {
	case *armcdn.ClientCertificateRequiredAndValidatedAdvancedSettings:
		revocationCheck = stringEnumPtr(m.CertificateRevocationCheck)
		fqdns = strPtrsToAny(m.AllowedFqdns)
		secrets = m.Secrets
	case *armcdn.ClientCertificateValidatedIfPresentedAdvancedSettings:
		revocationCheck = stringEnumPtr(m.CertificateRevocationCheck)
		fqdns = strPtrsToAny(m.AllowedFqdns)
		secrets = m.Secrets
	}
	for _, s := range secrets {
		if s != nil && s.ID != nil {
			secretIds = append(secretIds, *s.ID)
		}
	}
	return map[string]*llx.RawData{
		"mtlsScenario":                   llx.StringDataPtr(scenario),
		"mtlsCertificateRevocationCheck": llx.StringDataPtr(revocationCheck),
		"mtlsAllowedFqdns":               llx.ArrayData(fqdns, types.String),
		"mtlsSecretIds":                  llx.ArrayData(secretIds, types.String),
	}
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfile) originGroups() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()
	token := conn.Token()
	id := a.Id.Data

	resourceID, err := ParseResourceID(id)
	if err != nil {
		return nil, err
	}

	profileName := a.Name.Data

	client, err := armcdn.NewAFDOriginGroupsClient(resourceID.SubscriptionID, token, &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListByProfilePager(resourceID.ResourceGroup, profileName, nil)
	var res []any

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, og := range page.Value {
			if og == nil {
				continue
			}

			var provisioningState string
			var healthProbeSettings, loadBalancingSettings any
			if og.Properties != nil {
				if og.Properties.ProvisioningState != nil {
					provisioningState = string(*og.Properties.ProvisioningState)
				}
				var err error
				healthProbeSettings, err = convert.JsonToDict(og.Properties.HealthProbeSettings)
				if err != nil {
					return nil, err
				}
				loadBalancingSettings, err = convert.JsonToDict(og.Properties.LoadBalancingSettings)
				if err != nil {
					return nil, err
				}
			}

			auth := orZero(orZero(og.Properties).Authentication)
			mqlOg, err := CreateResource(a.MqlRuntime, "azure.subscription.frontDoorService.profile.originGroup", map[string]*llx.RawData{
				"id":                        llx.StringDataPtr(og.ID),
				"name":                      llx.StringDataPtr(og.Name),
				"provisioningState":         llx.StringData(provisioningState),
				"healthProbeSettings":       llx.DictData(healthProbeSettings),
				"loadBalancingSettings":     llx.DictData(loadBalancingSettings),
				"authenticationType":        llx.StringDataPtr(stringEnumPtr(auth.Type)),
				"authenticationScope":       llx.StringDataPtr(auth.Scope),
				"authenticationTokenHeader": llx.StringDataPtr(stringEnumPtr(auth.TokenDestinationHeader)),
			})
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(og.SystemData)
			if err != nil {
				return nil, err
			}
			mqlOgRes := mqlOg.(*mqlAzureSubscriptionFrontDoorServiceProfileOriginGroup)
			mqlOgRes.cacheSystemData = sysData
			mqlOgRes.cacheAuthenticationIdentityId = convert.ToValue(orZero(auth.UserAssignedIdentity).ID)
			res = append(res, mqlOg)
		}
	}

	return res, nil
}

// authenticationIdentity resolves the user-assigned identity Front Door
// authenticates to the origins with.
func (a *mqlAzureSubscriptionFrontDoorServiceProfileOriginGroup) authenticationIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	return userAssignedIdentityRef(a.MqlRuntime, a.cacheAuthenticationIdentityId, &a.AuthenticationIdentity)
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileOriginGroup) origins() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()
	token := conn.Token()
	id := a.Id.Data

	resourceID, err := ParseResourceID(id)
	if err != nil {
		return nil, err
	}

	profileName, err := resourceID.Component("profiles")
	if err != nil {
		return nil, err
	}

	originGroupName := a.Name.Data

	client, err := armcdn.NewAFDOriginsClient(resourceID.SubscriptionID, token, &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListByOriginGroupPager(resourceID.ResourceGroup, profileName, originGroupName, nil)
	var res []any

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, origin := range page.Value {
			if origin == nil {
				continue
			}

			var hostName, originHostHeader, enabledState, provisioningState string
			var httpPort, httpsPort, priority, weight int64
			if origin.Properties != nil {
				if origin.Properties.HostName != nil {
					hostName = *origin.Properties.HostName
				}
				if origin.Properties.OriginHostHeader != nil {
					originHostHeader = *origin.Properties.OriginHostHeader
				}
				if origin.Properties.EnabledState != nil {
					enabledState = string(*origin.Properties.EnabledState)
				}
				if origin.Properties.ProvisioningState != nil {
					provisioningState = string(*origin.Properties.ProvisioningState)
				}
				if origin.Properties.HTTPPort != nil {
					httpPort = int64(*origin.Properties.HTTPPort)
				}
				if origin.Properties.HTTPSPort != nil {
					httpsPort = int64(*origin.Properties.HTTPSPort)
				}
				if origin.Properties.Priority != nil {
					priority = int64(*origin.Properties.Priority)
				}
				if origin.Properties.Weight != nil {
					weight = int64(*origin.Properties.Weight)
				}
			}

			originProps := orZero(origin.Properties)
			mqlOrigin, err := CreateResource(a.MqlRuntime, "azure.subscription.frontDoorService.profile.originGroup.origin", map[string]*llx.RawData{
				"id":                                 llx.StringDataPtr(origin.ID),
				"name":                               llx.StringDataPtr(origin.Name),
				"hostName":                           llx.StringData(hostName),
				"httpPort":                           llx.IntData(httpPort),
				"httpsPort":                          llx.IntData(httpsPort),
				"originHostHeader":                   llx.StringData(originHostHeader),
				"certificateNameCheckEnabled":        llx.BoolDataPtr(originProps.EnforceCertificateNameCheck),
				"certificateNameCheckValidationMode": llx.StringDataPtr(stringEnumPtr(originProps.CertificateNameCheckValidationMode)),
				"customCertificateSubjects":          llx.ArrayData(strPtrsToAny(originProps.CustomCertificateSubjects), types.String),
				"priority":                           llx.IntData(priority),
				"weight":                             llx.IntData(weight),
				"enabledState":                       llx.StringData(enabledState),
				"provisioningState":                  llx.StringData(provisioningState),
			})
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(origin.SystemData)
			if err != nil {
				return nil, err
			}
			mqlOrigin.(*mqlAzureSubscriptionFrontDoorServiceProfileOriginGroupOrigin).cacheSystemData = sysData
			res = append(res, mqlOrigin)
		}
	}

	return res, nil
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileEndpointRoute) id() (string, error) {
	return a.Id.Data, nil
}

// routes fetches the routes for a Front Door endpoint.
func (a *mqlAzureSubscriptionFrontDoorServiceProfileEndpoint) routes() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()
	id := a.Id.Data
	resourceID, err := ParseResourceID(id)
	if err != nil {
		return nil, err
	}
	profileName, err := resourceID.Component("profiles")
	if err != nil {
		return nil, err
	}
	endpointName, err := resourceID.Component("afdEndpoints")
	if err != nil {
		return nil, err
	}

	client, err := armcdn.NewRoutesClient(resourceID.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListByEndpointPager(resourceID.ResourceGroup, profileName, endpointName, nil)
	var res []any
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, rt := range page.Value {
			if rt == nil {
				continue
			}
			var httpsRedirect, forwardingProtocol, linkToDefault, enabledState, originPath, originGroupId, provisioningState string
			var supportedProtocols, patternsToMatch []any
			if rt.Properties != nil {
				if rt.Properties.HTTPSRedirect != nil {
					httpsRedirect = string(*rt.Properties.HTTPSRedirect)
				}
				if rt.Properties.ForwardingProtocol != nil {
					forwardingProtocol = string(*rt.Properties.ForwardingProtocol)
				}
				if rt.Properties.LinkToDefaultDomain != nil {
					linkToDefault = string(*rt.Properties.LinkToDefaultDomain)
				}
				if rt.Properties.EnabledState != nil {
					enabledState = string(*rt.Properties.EnabledState)
				}
				if rt.Properties.OriginPath != nil {
					originPath = *rt.Properties.OriginPath
				}
				if rt.Properties.OriginGroup != nil && rt.Properties.OriginGroup.ID != nil {
					originGroupId = *rt.Properties.OriginGroup.ID
				}
				if rt.Properties.ProvisioningState != nil {
					provisioningState = string(*rt.Properties.ProvisioningState)
				}
				for _, p := range rt.Properties.SupportedProtocols {
					if p != nil {
						supportedProtocols = append(supportedProtocols, string(*p))
					}
				}
				for _, p := range rt.Properties.PatternsToMatch {
					if p != nil {
						patternsToMatch = append(patternsToMatch, *p)
					}
				}
			}
			mqlRt, err := CreateResource(a.MqlRuntime, "azure.subscription.frontDoorService.profile.endpoint.route", map[string]*llx.RawData{
				"id":                  llx.StringDataPtr(rt.ID),
				"name":                llx.StringDataPtr(rt.Name),
				"type":                llx.StringDataPtr(rt.Type),
				"httpsRedirect":       llx.StringData(httpsRedirect),
				"forwardingProtocol":  llx.StringData(forwardingProtocol),
				"linkToDefaultDomain": llx.StringData(linkToDefault),
				"enabledState":        llx.StringData(enabledState),
				"supportedProtocols":  llx.ArrayData(supportedProtocols, types.String),
				"patternsToMatch":     llx.ArrayData(patternsToMatch, types.String),
				"originPath":          llx.StringData(originPath),
				"originGroupId":       llx.StringData(originGroupId),
				"provisioningState":   llx.StringData(provisioningState),
			})
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(rt.SystemData)
			if err != nil {
				return nil, err
			}
			mqlRt.(*mqlAzureSubscriptionFrontDoorServiceProfileEndpointRoute).cacheSystemData = sysData
			res = append(res, mqlRt)
		}
	}
	return res, nil
}

type mqlAzureSubscriptionFrontDoorServiceProfileInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfile) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

type mqlAzureSubscriptionFrontDoorServiceProfileEndpointInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileEndpoint) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

type mqlAzureSubscriptionFrontDoorServiceProfileCustomDomainInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileCustomDomain) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

type mqlAzureSubscriptionFrontDoorServiceProfileOriginGroupInternal struct {
	cacheAuthenticationIdentityId string
	cacheSystemData               any
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileOriginGroup) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

type mqlAzureSubscriptionFrontDoorServiceProfileOriginGroupOriginInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileOriginGroupOrigin) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

type mqlAzureSubscriptionFrontDoorServiceProfileEndpointRouteInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileEndpointRoute) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

type mqlAzureSubscriptionFrontDoorServiceProfileSecurityPolicyInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionFrontDoorServiceProfileSecurityPolicy) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}
