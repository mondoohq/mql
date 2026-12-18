// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"maps"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/clickhousecloud/connection"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/netx"
)

type apiIPAccess struct {
	Source      string `json:"source"`
	Description string `json:"description"`
}

type apiEndpoint struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
}

type apiService struct {
	ID                           string        `json:"id"`
	Name                         string        `json:"name"`
	Provider                     string        `json:"provider"`
	Region                       string        `json:"region"`
	State                        string        `json:"state"`
	Tier                         string        `json:"tier"`
	IPAccessList                 []apiIPAccess `json:"ipAccessList"`
	Endpoints                    []apiEndpoint `json:"endpoints"`
	HasTransparentDataEncryption bool          `json:"hasTransparentDataEncryption"`
	PrivateEndpointIds           []string      `json:"privateEndpointIds"`
	IsReadonly                   bool          `json:"isReadonly"`
	MinReplicaMemoryGb           int           `json:"minReplicaMemoryGb"`
	MaxReplicaMemoryGb           int           `json:"maxReplicaMemoryGb"`
	NumReplicas                  int           `json:"numReplicas"`
	IdleScaling                  bool          `json:"idleScaling"`
	IdleTimeoutMinutes           int           `json:"idleTimeoutMinutes"`
	ReleaseChannel               string        `json:"releaseChannel"`

	TransparentDataEncryptionKeyID    string                                `json:"transparentDataEncryptionKeyId"`
	EncryptionRoleID                  string                                `json:"encryptionRoleId"`
	EncryptionKey                     string                                `json:"encryptionKey"`
	EncryptionAssumedRoleIdentifier   string                                `json:"encryptionAssumedRoleIdentifier"`
	TransparentDataEncryptionAzureKey *apiTransparentDataEncryptionAzureKey `json:"transparentDataEncryptionAzureKey"`
}

// apiTransparentDataEncryptionAzureKey is the customer key in Azure Key Vault
// that a service on Azure encrypts its data at rest with.
type apiTransparentDataEncryptionAzureKey struct {
	KeyVaultURI string `json:"keyVaultUri"`
	KeyName     string `json:"keyName"`
	KeyTenantID string `json:"keyTenantId"`
}

// encryptionAtRestData returns the service's encryption key references as MQL
// values. The API omits a reference that is not configured, and may send it as
// an empty string, so both read as null.
func encryptionAtRestData(svc apiService) map[string]*llx.RawData {
	var azure apiTransparentDataEncryptionAzureKey
	if svc.TransparentDataEncryptionAzureKey != nil {
		azure = *svc.TransparentDataEncryptionAzureKey
	}
	return map[string]*llx.RawData{
		"transparentDataEncryptionKeyId":            optionalString(svc.TransparentDataEncryptionKeyID),
		"encryptionRoleId":                          optionalString(svc.EncryptionRoleID),
		"encryptionKey":                             optionalString(svc.EncryptionKey),
		"encryptionAssumedRoleIdentifier":           optionalString(svc.EncryptionAssumedRoleIdentifier),
		"transparentDataEncryptionAzureKeyVaultUri": optionalString(azure.KeyVaultURI),
		"transparentDataEncryptionAzureKeyName":     optionalString(azure.KeyName),
		"transparentDataEncryptionAzureKeyTenantId": optionalString(azure.KeyTenantID),
	}
}

// optionalString is null for an empty string.
func optionalString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

func (r *mqlClickhousecloudOrganization) services() ([]any, error) {
	conn := clickhousecloudConn(r.MqlRuntime)
	// The ClickHouse Cloud org-scoped list endpoints (/services, /keys, /members)
	// are not paginated: the response envelope is {requestId, result, status}
	// with no cursor, so a single GET returns the full list.
	var services []apiService
	if err := conn.Get(conn.Context(), "/services", &services); err != nil {
		if connection.IsPermissionError(err) {
			return []any{}, nil
		}
		return nil, err
	}

	orgID := conn.OrgID()
	list := []any{}
	for i := range services {
		svc := services[i]

		ipList, openToAll, err := r.buildIPAccessList(orgID, svc)
		if err != nil {
			return nil, err
		}
		endpoints, err := r.buildEndpoints(orgID, svc)
		if err != nil {
			return nil, err
		}

		args := map[string]*llx.RawData{
			"__id":                         llx.StringData(orgID + "/service/" + svc.ID),
			"id":                           llx.StringData(svc.ID),
			"name":                         llx.StringData(svc.Name),
			"cloudProvider":                llx.StringData(svc.Provider),
			"region":                       llx.StringData(svc.Region),
			"state":                        llx.StringData(svc.State),
			"tier":                         llx.StringData(svc.Tier),
			"openToAllIps":                 llx.BoolData(openToAll),
			"ipAccessList":                 llx.ArrayData(ipList, types.Resource("clickhousecloud.service.ipAccess")),
			"endpoints":                    llx.ArrayData(endpoints, types.Resource("clickhousecloud.service.endpoint")),
			"hasTransparentDataEncryption": llx.BoolData(svc.HasTransparentDataEncryption),
			"hasPrivateEndpoints":          llx.BoolData(len(svc.PrivateEndpointIds) > 0),
			"privateEndpointIds":           llx.ArrayData(toAnySlice(svc.PrivateEndpointIds), types.String),
			"isReadonly":                   llx.BoolData(svc.IsReadonly),
			"minReplicaMemoryGb":           llx.IntData(int64(svc.MinReplicaMemoryGb)),
			"maxReplicaMemoryGb":           llx.IntData(int64(svc.MaxReplicaMemoryGb)),
			"numReplicas":                  llx.IntData(int64(svc.NumReplicas)),
			"idleScaling":                  llx.BoolData(svc.IdleScaling),
			"idleTimeoutMinutes":           llx.IntData(int64(svc.IdleTimeoutMinutes)),
			"releaseChannel":               llx.StringData(svc.ReleaseChannel),
		}
		maps.Copy(args, encryptionAtRestData(svc))
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.service", args)
		if err != nil {
			return nil, err
		}
		serviceWithOrg(res, r)
		list = append(list, res)
	}
	return list, nil
}

// mqlClickhousecloudServiceInternal carries the organization the service was
// listed under.
type mqlClickhousecloudServiceInternal struct {
	cacheOrg *mqlClickhousecloudOrganization
}

// ipAccessOpenToAllIps reports whether the allow-list's sources, taken
// together, permit every address of IPv4 or of IPv6. The entries are judged as
// a union, so 0.0.0.0/1 plus 128.0.0.0/1 permits every IPv4 address just as
// 0.0.0.0/0 does. An empty list permits nothing.
func ipAccessOpenToAllIps(list []apiIPAccess) bool {
	sources := make([]string, 0, len(list))
	for _, ip := range list {
		sources = append(sources, ip.Source)
	}
	set, _ := netx.ParseAddressSet(sources, netx.ParseOptions{})
	return set.ContainsAllAddresses()
}

// buildIPAccessList builds the typed ipAccess rows and reports whether the
// entries together open the service to all IPs.
func (r *mqlClickhousecloudOrganization) buildIPAccessList(orgID string, svc apiService) ([]any, bool, error) {
	out := []any{}
	openToAll := ipAccessOpenToAllIps(svc.IPAccessList)
	for i, ip := range svc.IPAccessList {
		// The index keeps the key unique even if the API ever returns duplicate
		// sources.
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.service.ipAccess", map[string]*llx.RawData{
			"__id":        llx.StringData(orgID + "/service/" + svc.ID + "/ip/" + strconv.Itoa(i) + "/" + ip.Source),
			"source":      llx.StringData(ip.Source),
			"description": llx.StringData(ip.Description),
		})
		if err != nil {
			return nil, false, err
		}
		out = append(out, res)
	}
	return out, openToAll, nil
}

func (r *mqlClickhousecloudOrganization) buildEndpoints(orgID string, svc apiService) ([]any, error) {
	out := []any{}
	for _, ep := range svc.Endpoints {
		// Include host and port so two endpoints sharing a protocol (for example
		// two https endpoints on different ports) get distinct keys.
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.service.endpoint", map[string]*llx.RawData{
			"__id":     llx.StringData(orgID + "/service/" + svc.ID + "/endpoint/" + ep.Protocol + "/" + ep.Host + ":" + strconv.Itoa(ep.Port)),
			"protocol": llx.StringData(ep.Protocol),
			"host":     llx.StringData(ep.Host),
			"port":     llx.IntData(int64(ep.Port)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
