// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
)

// containerRegistryRecord is one element of GET
// /cloud/project/{serviceName}/containerRegistry.
type containerRegistryRecord struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Region     string  `json:"region"`
	Status     string  `json:"status"`
	URL        string  `json:"url"`
	Version    string  `json:"version"`
	Size       int64   `json:"size"`
	IAMEnabled bool    `json:"iamEnabled"`
	CreatedAt  ovhTime `json:"createdAt"`
	UpdatedAt  ovhTime `json:"updatedAt"`
}

// registryIPRestriction is one element of GET
// .../containerRegistry/{registryID}/ipRestrictions/{management,registry}.
type registryIPRestriction struct {
	IPBlock     string `json:"ipBlock"`
	Description string `json:"description"`
}

func ipBlocks(recs []registryIPRestriction) []string {
	res := make([]string, 0, len(recs))
	for _, r := range recs {
		if r.IPBlock != "" {
			res = append(res, r.IPBlock)
		}
	}
	return res
}

type mqlOvhcloudCloudProjectContainerRegistryInternal struct {
	projectID string
}

func (r *mqlOvhcloudCloudProject) containerRegistries() ([]any, error) {
	var recs []containerRegistryRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/containerRegistry", "publicCloudProject:apiovh:containerRegistry/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		reg, err := newResource[*mqlOvhcloudCloudProjectContainerRegistry](r.MqlRuntime, ResourceOvhcloudCloudProjectContainerRegistry, map[string]*llx.RawData{
			"__id":       llx.StringData("containerRegistry/" + r.Id.Data + "/" + rec.ID),
			"id":         llx.StringData(rec.ID),
			"name":       llx.StringData(rec.Name),
			"region":     llx.StringData(rec.Region),
			"status":     llx.StringData(rec.Status),
			"url":        llx.StringData(rec.URL),
			"version":    llx.StringData(rec.Version),
			"sizeBytes":  llx.IntData(rec.Size),
			"iamEnabled": llx.BoolData(rec.IAMEnabled),
			"createdAt":  rec.CreatedAt.data(),
			"updatedAt":  rec.UpdatedAt.data(),
		})
		if err != nil {
			return nil, err
		}
		reg.projectID = r.Id.Data
		res = append(res, reg)
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectContainerRegistry) basePath() string {
	return "/cloud/project/" + esc(r.projectID) + "/containerRegistry/" + esc(r.Id.Data)
}

func (r *mqlOvhcloudCloudProjectContainerRegistry) ipRestrictions(kind string) ([]any, error) {
	var recs []registryIPRestriction
	if err := apiGet(r.MqlRuntime, r.basePath()+"/ipRestrictions/"+kind, "publicCloudProject:apiovh:containerRegistry/ipRestrictions/"+kind+"/get", &recs); err != nil {
		return nil, err
	}
	return strSlice(ipBlocks(recs)), nil
}

func (r *mqlOvhcloudCloudProjectContainerRegistry) registryIpRestrictions() ([]any, error) {
	return r.ipRestrictions("registry")
}

func (r *mqlOvhcloudCloudProjectContainerRegistry) managementIpRestrictions() ([]any, error) {
	return r.ipRestrictions("management")
}

func (r *mqlOvhcloudCloudProjectContainerRegistry) isPublic() (bool, error) {
	reg := r.GetRegistryIpRestrictions()
	if reg.Error != nil {
		return false, reg.Error
	}
	mgmt := r.GetManagementIpRestrictions()
	if mgmt.Error != nil {
		return false, mgmt.Error
	}
	return admitsAnyAddress(anyStrings(reg.Data)) || admitsAnyAddress(anyStrings(mgmt.Data)), nil
}

// admitsAnyAddress reports whether an allow list admits every address: an
// empty list is no filter, and 0.0.0.0/0 or ::/0 admits everyone.
func admitsAnyAddress(cidrs []string) bool {
	if len(cidrs) == 0 {
		return true
	}
	for _, c := range cidrs {
		if isAnyAddress(c) {
			return true
		}
	}
	return false
}

func anyStrings(list []any) []string {
	res := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok {
			res = append(res, s)
		}
	}
	return res
}

// registryOIDCRecord is GET .../containerRegistry/{registryID}/openIdConnect.
// The client secret the API can return is left out of the struct, so it is
// never decoded. A setting the API leaves out reads as null.
type registryOIDCRecord struct {
	Name        *string `json:"name"`
	Endpoint    *string `json:"endpoint"`
	ClientID    *string `json:"clientId"`
	Scope       *string `json:"scope"`
	GroupsClaim *string `json:"groupsClaim"`
	UserClaim   *string `json:"userClaim"`
	AdminGroup  *string `json:"adminGroup"`
	GroupFilter *string `json:"groupFilter"`
	AutoOnboard *bool   `json:"autoOnboard"`
	VerifyCert  *bool   `json:"verifyCert"`
	Status      *string `json:"status"`
}

func (r *mqlOvhcloudCloudProjectContainerRegistry) openIdConnect() (any, error) {
	var rec registryOIDCRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/openIdConnect", "publicCloudProject:apiovh:containerRegistry/openIdConnect/get", &rec); err != nil {
		if isNotFoundErr(err) {
			// No OIDC provider is configured on the registry.
			setNull(&r.OpenIdConnect)
			return nil, nil
		}
		return nil, err
	}
	return toDict(rec)
}
