// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	network "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v13"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

func (a *mqlAzureSubscriptionNetworkServiceApplicationGatewayProbe) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionNetworkServiceApplicationGateway) probes() ([]any, error) {
	res := []any{}
	for _, p := range orZero(a.cacheProperties).Probes {
		if p == nil || p.ID == nil {
			continue
		}
		mqlProbe, err := appGatewayProbeToMql(a.MqlRuntime, p)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlProbe)
	}
	return res, nil
}

func appGatewayProbeToMql(runtime *plugin.Runtime, probe *network.ApplicationGatewayProbe) (plugin.Resource, error) {
	p := orZero(probe.Properties)
	match := orZero(p.Match)
	return CreateResource(runtime, ResourceAzureSubscriptionNetworkServiceApplicationGatewayProbe, map[string]*llx.RawData{
		"id":                                  llx.StringDataPtr(probe.ID),
		"name":                                llx.StringDataPtr(probe.Name),
		"protocol":                            llx.StringDataPtr(stringEnumPtr(p.Protocol)),
		"host":                                llx.StringDataPtr(p.Host),
		"path":                                llx.StringDataPtr(p.Path),
		"port":                                llx.IntDataPtr(p.Port),
		"intervalSeconds":                     llx.IntDataPtr(p.Interval),
		"timeoutSeconds":                      llx.IntDataPtr(p.Timeout),
		"unhealthyThreshold":                  llx.IntDataPtr(p.UnhealthyThreshold),
		"minServers":                          llx.IntDataPtr(p.MinServers),
		"pickHostNameFromBackendHttpSettings": llx.BoolDataPtr(p.PickHostNameFromBackendHTTPSettings),
		"serverNameIndication":                llx.StringDataPtr(p.ServerNameIndication),
		"pickServerNameIndicationFromBackendSettings": llx.BoolDataPtr(p.PickServerNameIndicationFromBackendSettings),
		"matchBody":         llx.StringDataPtr(match.Body),
		"matchStatusCodes":  llx.ArrayData(strPtrsToAny(match.StatusCodes), types.String),
		"provisioningState": llx.StringDataPtr(stringEnumPtr(p.ProvisioningState)),
	})
}

type mqlAzureSubscriptionNetworkServiceApplicationGatewayL4BackendSettingInternal struct {
	cacheProbe       *network.ApplicationGatewayProbe
	cacheRootCertIds []any
}

func (a *mqlAzureSubscriptionNetworkServiceApplicationGatewayL4BackendSetting) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionNetworkServiceApplicationGateway) l4BackendSettings() ([]any, error) {
	props := orZero(a.cacheProperties)
	res := []any{}
	for _, s := range props.BackendSettingsCollection {
		if s == nil || s.ID == nil {
			continue
		}
		p := orZero(s.Properties)
		r, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionNetworkServiceApplicationGatewayL4BackendSetting, map[string]*llx.RawData{
			"id":       llx.StringDataPtr(s.ID),
			"name":     llx.StringDataPtr(s.Name),
			"protocol": llx.StringDataPtr(stringEnumPtr(p.Protocol)),
			"port":     llx.IntDataPtr(p.Port),
			"hostName": llx.StringDataPtr(p.HostName),
			"pickServerNameIndicationFromBackendAddress": llx.BoolDataPtr(p.PickServerNameIndicationFromBackendAddress),
			"validateCertChainAndExpiry":                 llx.BoolDataPtr(p.ValidateCertChainAndExpiry),
			"validateSNI":                                llx.BoolDataPtr(p.ValidateSNI),
			"clientIpPreservationEnabled":                llx.BoolDataPtr(p.EnableL4ClientIPPreservation),
			"timeoutSeconds":                             llx.IntDataPtr(p.Timeout),
			"provisioningState":                          llx.StringDataPtr(stringEnumPtr(p.ProvisioningState)),
		})
		if err != nil {
			return nil, err
		}
		setting := r.(*mqlAzureSubscriptionNetworkServiceApplicationGatewayL4BackendSetting)
		setting.cacheProbe = appGatewayProbeByID(props.Probes, convert.ToValue(orZero(p.Probe).ID))
		for _, c := range p.TrustedRootCertificates {
			if c != nil && c.ID != nil {
				setting.cacheRootCertIds = append(setting.cacheRootCertIds, *c.ID)
			}
		}
		res = append(res, setting)
	}
	return res, nil
}

// appGatewayProbeByID returns the gateway's probe with the given ARM ID, or nil.
// ARM IDs are case-insensitive.
func appGatewayProbeByID(probes []*network.ApplicationGatewayProbe, id string) *network.ApplicationGatewayProbe {
	if id == "" {
		return nil
	}
	for _, p := range probes {
		if p != nil && p.ID != nil && strings.EqualFold(*p.ID, id) {
			return p
		}
	}
	return nil
}

func (a *mqlAzureSubscriptionNetworkServiceApplicationGatewayL4BackendSetting) probe() (*mqlAzureSubscriptionNetworkServiceApplicationGatewayProbe, error) {
	if a.cacheProbe == nil {
		a.Probe.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := appGatewayProbeToMql(a.MqlRuntime, a.cacheProbe)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionNetworkServiceApplicationGatewayProbe), nil
}

func (a *mqlAzureSubscriptionNetworkServiceApplicationGatewayL4BackendSetting) trustedRootCertificates() ([]any, error) {
	return appGatewayCachedResources(a.MqlRuntime, ResourceAzureSubscriptionNetworkServiceApplicationGatewayTrustedRootCertificate,
		"trusted root certificate", a.cacheRootCertIds)
}
