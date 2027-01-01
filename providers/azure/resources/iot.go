// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/iothub/armiothub/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

type mqlAzureSubscriptionIotServiceIotHubInternal struct {
	cacheDeviceRegistryIdentityId   string
	cacheEventStreams               []*armiothub.RoutingEventStreamProperties
	cacheSystemData                 any
	cacheUserAssignedIdentityIds    []string
	cachePrivateEndpointConnections []*armiothub.PrivateEndpointConnection
	cacheIPFilterRules              []*armiothub.IPFilterRule
}

func (a *mqlAzureSubscriptionIotService) id() (string, error) {
	return "azure.subscription.iot/" + a.SubscriptionId.Data, nil
}

func (a *mqlAzureSubscriptionIotServiceIotHub) userAssignedIdentities() ([]any, error) {
	return resolveUserAssignedIdentities(a.MqlRuntime, a.cacheUserAssignedIdentityIds)
}

func (a *mqlAzureSubscriptionIotServiceIotHub) privateEndpointConnections() ([]any, error) {
	return azurePrivateEndpointConnectionsToMql(a.MqlRuntime, a.cachePrivateEndpointConnections)
}

func (a *mqlAzureSubscriptionIotServiceIotHub) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionIotServiceIotHub) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionIotServiceIotHub) diagnosticSettings() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	return getDiagnosticSettings(a.Id.Data, a.MqlRuntime, conn)
}

func (a *mqlAzureSubscriptionIotServiceIotHub) diagnosticSettingsCategories() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	return getDiagnosticSettingsCategories(a.Id.Data, a.MqlRuntime, conn)
}

func initAzureSubscriptionIotService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}

	conn, ok := runtime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, nil, fmt.Errorf("invalid connection provided, it is not an Azure connection")
	}
	args["subscriptionId"] = llx.StringData(conn.SubId())

	return args, nil, nil
}

// initAzureSubscriptionIotServiceIotHub resolves a single IoT hub. When called
// without arguments it falls back to the discovered asset's platform id (see
// getAssetIdentifier), so an azure-iot-iothub asset resolves to its backing
// hub instead of an empty husk.
func initAzureSubscriptionIotServiceIotHub(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	if len(args) == 0 {
		if ids := getAssetIdentifier(runtime); ids != nil && ids.id != "" {
			args["id"] = llx.StringData(ids.id)
		}
	}

	if args["id"] == nil {
		return nil, nil, fmt.Errorf("id required to fetch azure iot hub")
	}

	conn, ok := runtime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, nil, fmt.Errorf("invalid connection provided, it is not an Azure connection")
	}

	res, err := NewResource(runtime, "azure.subscription.iotService", map[string]*llx.RawData{
		"subscriptionId": llx.StringData(conn.SubId()),
	})
	if err != nil {
		return nil, nil, err
	}
	iotSvc := res.(*mqlAzureSubscriptionIotService)
	hubs := iotSvc.GetIotHubs()
	if hubs.Error != nil {
		return nil, nil, hubs.Error
	}
	id, ok := args["id"].Value.(string)
	if !ok {
		return nil, nil, errors.New("id must be a non-nil string value")
	}
	for _, entry := range hubs.Data {
		hub := entry.(*mqlAzureSubscriptionIotServiceIotHub)
		if hub.Id.Data == id {
			return args, hub, nil
		}
	}

	return nil, nil, fmt.Errorf("azure iot hub does not exist")
}

// iotHubs returns typed IoT hub resources with security-relevant fields populated.
func (a *mqlAzureSubscriptionIotService) iotHubs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	ctx := context.Background()
	token := conn.Token()
	subscriptionID := a.SubscriptionId.Data

	clientFactory, err := armiothub.NewClientFactory(subscriptionID, token, &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	client := clientFactory.NewResourceClient()
	pager := client.NewListBySubscriptionPager(nil)

	var res []any
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, hub := range page.Value {
			if hub == nil {
				continue
			}

			sku, err := convert.JsonToDict(hub.SKU)
			if err != nil {
				return nil, err
			}

			var publicNetworkAccess *string
			var provisioningState, state, hostName, minTlsVersion string
			var disableLocalAuth, disableDeviceSAS, disableModuleSAS, restrictOutbound, enableDataResidency *bool
			var allowedFqdns []any
			var nrs any
			if props := hub.Properties; props != nil {
				if props.ProvisioningState != nil {
					provisioningState = *props.ProvisioningState
				}
				if props.State != nil {
					state = *props.State
				}
				if props.HostName != nil {
					hostName = *props.HostName
				}
				if props.MinTLSVersion != nil {
					minTlsVersion = *props.MinTLSVersion
				}
				publicNetworkAccess, disableDeviceSAS, disableModuleSAS, restrictOutbound = iotHubNetworkDefaults(props)
				disableLocalAuth = props.DisableLocalAuth
				enableDataResidency = props.EnableDataResidency
				for _, fqdn := range props.AllowedFqdnList {
					if fqdn != nil {
						allowedFqdns = append(allowedFqdns, *fqdn)
					}
				}
				if props.NetworkRuleSets != nil {
					if d, err := convert.JsonToDict(props.NetworkRuleSets); err == nil {
						nrs = d
					}
				}
			}

			var identityType, identityPrincipalId, identityTenantId *string
			var userAssignedIdentityIds []string
			if hub.Identity != nil {
				if hub.Identity.Type != nil {
					s := string(*hub.Identity.Type)
					identityType = &s
				}
				identityPrincipalId = hub.Identity.PrincipalID
				identityTenantId = hub.Identity.TenantID
				userAssignedIdentityIds = sortedUserAssignedIdentityIDs(hub.Identity.UserAssignedIdentities)
			}

			hubProps := orZero(hub.Properties)
			registry := orZero(hubProps.DeviceRegistry)
			args := map[string]*llx.RawData{
				"id":                            llx.StringDataPtr(hub.ID),
				"name":                          llx.StringDataPtr(hub.Name),
				"type":                          llx.StringDataPtr(hub.Type),
				"location":                      llx.StringDataPtr(hub.Location),
				"tags":                          llx.MapData(convert.PtrMapStrToInterface(hub.Tags), types.String),
				"sku":                           llx.DictData(sku),
				"provisioningState":             llx.StringData(provisioningState),
				"state":                         llx.StringData(state),
				"hostName":                      llx.StringData(hostName),
				"deviceHostName":                llx.StringDataPtr(hubProps.DeviceHostName),
				"serviceHostName":               llx.StringDataPtr(hubProps.ServiceHostName),
				"deviceRegistryNamespaceId":     llx.StringDataPtr(registry.NamespaceResourceID),
				"deviceRegistryNamespaceUuid":   llx.StringDataPtr(registry.NamespaceUUID),
				"deviceRegistryHostName":        llx.StringDataPtr(registry.DataPlaneHostName),
				"deviceRegistryLinkState":       llx.StringDataPtr(stringEnumPtr(orZero(registry.LinkingProperties).State)),
				"deviceRegistryLinkError":       llx.StringDataPtr(orZero(orZero(registry.LinkingProperties).Error).Message),
				"deviceRegistryIdentityType":    llx.StringDataPtr(stringEnumPtr(orZero(registry.Identity).Type)),
				"disableLocalAuth":              llx.BoolDataPtr(disableLocalAuth),
				"disableDeviceSAS":              llx.BoolDataPtr(disableDeviceSAS),
				"disableModuleSAS":              llx.BoolDataPtr(disableModuleSAS),
				"minTlsVersion":                 llx.StringData(minTlsVersion),
				"publicNetworkAccess":           llx.StringDataPtr(publicNetworkAccess),
				"restrictOutboundNetworkAccess": llx.BoolDataPtr(restrictOutbound),
				"allowedFqdnList":               llx.ArrayData(allowedFqdns, types.String),
				"enableDataResidency":           llx.BoolDataPtr(enableDataResidency),
				"networkRuleSet":                llx.DictData(nrs),
				"identityType":                  llx.StringDataPtr(identityType),
				"principalId":                   llx.StringDataPtr(identityPrincipalId),
				"tenantId":                      llx.StringDataPtr(identityTenantId),
			}
			hubSku := orZero(hub.SKU)
			if err := setSkuData(a.MqlRuntime, args, skuName(hubSku.Name), skuTier(hubSku.Tier), skuCapacity(hubSku.Capacity)); err != nil {
				return nil, err
			}

			mqlHub, err := CreateResource(a.MqlRuntime, "azure.subscription.iotService.iotHub", args)
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(hub.SystemData)
			if err != nil {
				return nil, err
			}
			mqlHubRes := mqlHub.(*mqlAzureSubscriptionIotServiceIotHub)
			mqlHubRes.cacheSystemData = sysData
			mqlHubRes.cacheDeviceRegistryIdentityId = convert.ToValue(orZero(registry.Identity).UserAssignedIdentity)
			mqlHubRes.cacheEventStreams = orZero(orZero(hubProps.Routing).Endpoints).EventStreams
			mqlHubRes.cacheUserAssignedIdentityIds = userAssignedIdentityIds
			if hub.Properties != nil {
				mqlHubRes.cachePrivateEndpointConnections = hub.Properties.PrivateEndpointConnections
				mqlHubRes.cacheIPFilterRules = hub.Properties.IPFilterRules
			}
			res = append(res, mqlHub)
		}
	}
	return res, nil
}

func (a *mqlAzureSubscriptionIotServiceIotHub) deviceRegistryIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	return userAssignedIdentityRef(a.MqlRuntime, a.cacheDeviceRegistryIdentityId, &a.DeviceRegistryIdentity)
}

type mqlAzureSubscriptionIotServiceIotHubEventStreamEndpointInternal struct {
	cacheIdentityId string
}

func (a *mqlAzureSubscriptionIotServiceIotHubEventStreamEndpoint) identity() (*mqlAzureSubscriptionManagedIdentity, error) {
	return userAssignedIdentityRef(a.MqlRuntime, a.cacheIdentityId, &a.Identity)
}

func (a *mqlAzureSubscriptionIotServiceIotHub) eventStreamEndpoints() ([]any, error) {
	res := []any{}
	for _, e := range a.cacheEventStreams {
		if e == nil {
			continue
		}
		// Endpoint names are unique within a hub, and only there.
		r, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionIotServiceIotHubEventStreamEndpoint, map[string]*llx.RawData{
			"__id":               llx.StringData(subResourceCacheID(nil, a.Id.Data, "eventStreamEndpoints", convert.ToValue(e.Name))),
			"name":               llx.StringDataPtr(e.Name),
			"endpointHost":       llx.StringData(endpointHostname(convert.ToValue(e.EndpointURI))),
			"entityPath":         llx.StringDataPtr(e.EntityPath),
			"authenticationType": llx.StringDataPtr(stringEnumPtr(e.AuthenticationType)),
			"workspaceId":        llx.StringDataPtr(e.WorkspaceID),
			"eventStreamId":      llx.StringDataPtr(e.EventStreamID),
			"sourceId":           llx.StringDataPtr(e.SourceID),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAzureSubscriptionIotServiceIotHubEventStreamEndpoint).cacheIdentityId = convert.ToValue(orZero(e.Identity).UserAssignedIdentity)
		res = append(res, r)
	}
	return res, nil
}

// ipFilterRules returns the hub's legacy IP filter rules, in evaluation order.
func (a *mqlAzureSubscriptionIotServiceIotHub) ipFilterRules() ([]any, error) {
	res := []any{}
	for i, rule := range a.cacheIPFilterRules {
		if rule == nil {
			continue
		}
		r, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionIotServiceIotHubIpFilterRule,
			map[string]*llx.RawData{
				"__id":   llx.StringData(iotHubIPFilterRuleID(a.Id.Data, i, rule.FilterName)),
				"name":   llx.StringDataPtr(rule.FilterName),
				"action": llx.StringDataPtr(stringEnumPtr(rule.Action)),
				"ipMask": llx.StringDataPtr(rule.IPMask),
			})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// iotHubNetworkDefaults reads the hub's public network access and SAS and
// egress switches. Azure omits each of them from a hub created with default
// settings rather than returning its default, so an absent value is reported
// as the documented default: public network access "Enabled", the three
// switches false. Passing the absence through as null left the most common,
// internet-reachable hub unidentifiable as such.
func iotHubNetworkDefaults(props *armiothub.Properties) (publicNetworkAccess *string, disableDeviceSAS, disableModuleSAS, restrictOutbound *bool) {
	publicNetworkAccess = new(string(armiothub.PublicNetworkAccessEnabled))
	if props.PublicNetworkAccess != nil {
		publicNetworkAccess = enumStringPtr(props.PublicNetworkAccess)
	}
	orFalse := func(b *bool) *bool {
		if b == nil {
			return new(false)
		}
		return b
	}
	return publicNetworkAccess, orFalse(props.DisableDeviceSAS), orFalse(props.DisableModuleSAS), orFalse(props.RestrictOutboundNetworkAccess)
}

// iotHubIPFilterRuleID keys an IP filter rule by its name, which Azure keeps
// unique within a hub, so the ID stays stable when rules are reordered. A rule
// without a name falls back to its position.
func iotHubIPFilterRuleID(hubID string, index int, name *string) string {
	if name != nil && *name != "" {
		return hubID + "/ipFilterRules/" + *name
	}
	return fmt.Sprintf("%s/ipFilterRules/#%d", hubID, index)
}

// certificates lists the X.509 CA certificates registered on the hub. The
// API returns the whole set in one response.
func (a *mqlAzureSubscriptionIotServiceIotHub) certificates() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	resourceID, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return nil, err
	}
	client, err := armiothub.NewCertificatesClient(resourceID.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	resp, err := client.ListByIotHub(context.Background(), resourceID.ResourceGroup, a.Name.Data, nil)
	if err != nil {
		return nil, classifyAzureRefusal(err, "Microsoft.Devices/IotHubs/certificates/Read")
	}
	res := []any{}
	for _, c := range resp.Value {
		if c == nil || c.ID == nil {
			continue
		}
		mqlCert, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionIotServiceIotHubCertificate, iotHubCertificateArgs(c))
		if err != nil {
			return nil, err
		}
		cert := mqlCert.(*mqlAzureSubscriptionIotServiceIotHubCertificate)
		if c.Properties != nil {
			cert.cacheCertificate = convert.ToValue(c.Properties.Certificate)
		}
		res = append(res, cert)
	}
	return res, nil
}

// iotHubCertificateArgs maps a CA certificate onto its fields. A certificate
// without properties reports null rather than zero values.
func iotHubCertificateArgs(c *armiothub.CertificateDescription) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"id":                     llx.StringDataPtr(c.ID),
		"name":                   llx.StringDataPtr(c.Name),
		"subject":                llx.NilData,
		"thumbprint":             llx.NilData,
		"certificateAuthorityId": llx.NilData,
		"isVerified":             llx.NilData,
		"expiry":                 llx.NilData,
		"created":                llx.NilData,
		"updated":                llx.NilData,
	}
	if p := c.Properties; p != nil {
		args["subject"] = llx.StringDataPtr(p.Subject)
		args["thumbprint"] = llx.StringDataPtr(p.Thumbprint)
		args["certificateAuthorityId"] = llx.StringDataPtr(p.CertificateAuthorityResourceID)
		args["isVerified"] = llx.BoolDataPtr(p.IsVerified)
		args["expiry"] = llx.TimeDataPtr(p.Expiry)
		args["created"] = llx.TimeDataPtr(p.Created)
		args["updated"] = llx.TimeDataPtr(p.Updated)
	}
	return args
}

type mqlAzureSubscriptionIotServiceIotHubCertificateInternal struct {
	cacheCertificate string
}

func (a *mqlAzureSubscriptionIotServiceIotHubCertificate) id() (string, error) {
	return a.Id.Data, nil
}

// certificate parses the certificate content IoT Hub returns, which is PEM or
// base64 DER depending on how the certificate was uploaded.
func (a *mqlAzureSubscriptionIotServiceIotHubCertificate) certificate() (plugin.Resource, error) {
	return azureCertificateResource(a.MqlRuntime, a.cacheCertificate, &a.Certificate)
}
