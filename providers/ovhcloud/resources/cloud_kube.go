// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// kubeClusterRecord is GET /cloud/project/{serviceName}/kube/{kubeId}.
type kubeClusterRecord struct {
	ID                     string             `json:"id"`
	Name                   string             `json:"name"`
	Region                 string             `json:"region"`
	Version                string             `json:"version"`
	Status                 string             `json:"status"`
	Plan                   string             `json:"plan"`
	UpdatePolicy           string             `json:"updatePolicy"`
	IsUpToDate             bool               `json:"isUpToDate"`
	ControlPlaneIsUpToDate bool               `json:"controlPlaneIsUpToDate"`
	NextUpgradeVersions    []string           `json:"nextUpgradeVersions"`
	URL                    string             `json:"url"`
	NodesURL               string             `json:"nodesUrl"`
	KubeProxyMode          string             `json:"kubeProxyMode"`
	PrivateNetworkID       string             `json:"privateNetworkId"`
	NodesSubnetID          string             `json:"nodesSubnetId"`
	LoadBalancersSubnetID  string             `json:"loadBalancersSubnetId"`
	AuditLogsSubscribed    bool               `json:"auditLogsSubscribed"`
	Customization          *kubeCustomization `json:"customization"`
	CreatedAt              ovhTime            `json:"createdAt"`
	UpdatedAt              ovhTime            `json:"updatedAt"`
}

type kubeCustomization struct {
	APIServer *struct {
		AdmissionPlugins *struct {
			Enabled  []string `json:"enabled"`
			Disabled []string `json:"disabled"`
		} `json:"admissionPlugins"`
	} `json:"apiServer"`
	KubeProxy any `json:"kubeProxy"`
	Cilium    any `json:"cilium"`
}

func (c *kubeCustomization) admissionPlugins() (enabled, disabled []string) {
	if c == nil || c.APIServer == nil || c.APIServer.AdmissionPlugins == nil {
		return nil, nil
	}
	return c.APIServer.AdmissionPlugins.Enabled, c.APIServer.AdmissionPlugins.Disabled
}

type mqlOvhcloudCloudProjectKubeInternal struct {
	projectID        string
	privateNetworkID string
}

func (r *mqlOvhcloudCloudProject) kubeClusters() ([]any, error) {
	var ids []string
	if err := apiGet(r.MqlRuntime, r.basePath()+"/kube", "publicCloudProject:apiovh:kube/get", &ids); err != nil {
		return nil, err
	}
	projectID := r.Id.Data
	return fetchEach(r.MqlRuntime, ids, func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		var rec kubeClusterRecord
		if err := apiGet(runtime, "/cloud/project/"+esc(projectID)+"/kube/"+esc(id), "publicCloudProject:apiovh:kube/get", &rec); err != nil {
			return nil, err
		}
		return newKubeCluster(runtime, projectID, rec)
	})
}

func newKubeCluster(runtime *plugin.Runtime, projectID string, rec kubeClusterRecord) (*mqlOvhcloudCloudProjectKube, error) {
	customization, err := toDict(rec.Customization)
	if err != nil {
		return nil, err
	}
	enabled, disabled := rec.Customization.admissionPlugins()
	k, err := newResource[*mqlOvhcloudCloudProjectKube](runtime, ResourceOvhcloudCloudProjectKube, map[string]*llx.RawData{
		"__id":                     llx.StringData("kube/" + projectID + "/" + rec.ID),
		"id":                       llx.StringData(rec.ID),
		"name":                     llx.StringData(rec.Name),
		"region":                   llx.StringData(rec.Region),
		"version":                  llx.StringData(rec.Version),
		"status":                   llx.StringData(rec.Status),
		"plan":                     llx.StringData(rec.Plan),
		"updatePolicy":             llx.StringData(rec.UpdatePolicy),
		"isUpToDate":               llx.BoolData(rec.IsUpToDate),
		"controlPlaneIsUpToDate":   llx.BoolData(rec.ControlPlaneIsUpToDate),
		"nextUpgradeVersions":      llx.ArrayData(strSlice(rec.NextUpgradeVersions), types.String),
		"url":                      llx.StringData(rec.URL),
		"nodesUrl":                 llx.StringData(rec.NodesURL),
		"kubeProxyMode":            llx.StringData(rec.KubeProxyMode),
		"nodesSubnetId":            llx.StringData(rec.NodesSubnetID),
		"loadBalancersSubnetId":    llx.StringData(rec.LoadBalancersSubnetID),
		"auditLogsSubscribed":      llx.BoolData(rec.AuditLogsSubscribed),
		"enabledAdmissionPlugins":  llx.ArrayData(strSlice(enabled), types.String),
		"disabledAdmissionPlugins": llx.ArrayData(strSlice(disabled), types.String),
		"customization":            llx.DictData(customization),
		"createdAt":                rec.CreatedAt.data(),
		"updatedAt":                rec.UpdatedAt.data(),
	})
	if err != nil {
		return nil, err
	}
	k.projectID = projectID
	k.privateNetworkID = rec.PrivateNetworkID
	return k, nil
}

func (r *mqlOvhcloudCloudProjectKube) basePath() string {
	return "/cloud/project/" + esc(r.projectID) + "/kube/" + esc(r.Id.Data)
}

func (r *mqlOvhcloudCloudProjectKube) privateNetwork() (*mqlOvhcloudCloudProjectPrivateNetwork, error) {
	n, err := privateNetworkByID(r.MqlRuntime, r.projectID, r.privateNetworkID)
	if err != nil {
		return nil, err
	}
	if n == nil {
		setNull(&r.PrivateNetwork)
	}
	return n, nil
}

func (r *mqlOvhcloudCloudProjectKube) allowedIpRanges() ([]any, error) {
	var ips []string
	if err := apiGet(r.MqlRuntime, r.basePath()+"/ipRestrictions", "publicCloudProject:apiovh:kube/ipRestrictions/get", &ips); err != nil {
		return nil, err
	}
	return strSlice(ips), nil
}

func (r *mqlOvhcloudCloudProjectKube) isApiServerPublic() (bool, error) {
	ips := r.GetAllowedIpRanges()
	if ips.Error != nil {
		return false, ips.Error
	}
	restrictions := make([]string, 0, len(ips.Data))
	for _, x := range ips.Data {
		restrictions = append(restrictions, x.(string))
	}
	return isAPIServerPublic(restrictions), nil
}

// isAPIServerPublic reports whether a cluster's IP restrictions let any
// address reach its API server. No restriction at all means no filter.
func isAPIServerPublic(restrictions []string) bool {
	if len(restrictions) == 0 {
		return true
	}
	for _, ip := range restrictions {
		if isAnyAddress(ip) {
			return true
		}
	}
	return false
}

func (r *mqlOvhcloudCloudProjectKube) openIdConnect() (any, error) {
	var rec map[string]any
	err := apiGet(r.MqlRuntime, r.basePath()+"/openIdConnect", "publicCloudProject:apiovh:kube/openIdConnect/get", &rec)
	if err != nil {
		if isNotFoundErr(err) {
			// No OIDC provider is configured on the cluster.
			setNull(&r.OpenIdConnect)
			return nil, nil
		}
		return nil, err
	}
	// The CA certificate is public material but long; it says nothing an
	// audit needs beyond its presence.
	if ca, ok := rec["caContent"]; ok {
		delete(rec, "caContent")
		rec["hasCaContent"] = ca != nil && ca != ""
	}
	return toDict(rec)
}

// nodePoolRecord is one element of GET
// /cloud/project/{serviceName}/kube/{kubeId}/nodepool.
type nodePoolRecord struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Flavor            string   `json:"flavor"`
	DesiredNodes      int64    `json:"desiredNodes"`
	MinNodes          int64    `json:"minNodes"`
	MaxNodes          int64    `json:"maxNodes"`
	CurrentNodes      int64    `json:"currentNodes"`
	AvailableNodes    int64    `json:"availableNodes"`
	Autoscale         bool     `json:"autoscale"`
	AntiAffinity      bool     `json:"antiAffinity"`
	MonthlyBilled     bool     `json:"monthlyBilled"`
	AvailabilityZones []string `json:"availabilityZones"`
	Status            string   `json:"status"`
	CreatedAt         ovhTime  `json:"createdAt"`
	UpdatedAt         ovhTime  `json:"updatedAt"`
}

func (r *mqlOvhcloudCloudProjectKube) nodepools() ([]any, error) {
	var recs []nodePoolRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/nodepool", "publicCloudProject:apiovh:kube/nodepool/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		p, err := CreateResource(r.MqlRuntime, ResourceOvhcloudCloudProjectKubeNodepool, map[string]*llx.RawData{
			"__id":                  llx.StringData("kubeNodepool/" + r.projectID + "/" + r.Id.Data + "/" + rec.ID),
			"id":                    llx.StringData(rec.ID),
			"name":                  llx.StringData(rec.Name),
			"flavor":                llx.StringData(rec.Flavor),
			"desiredNodes":          llx.IntData(rec.DesiredNodes),
			"minNodes":              llx.IntData(rec.MinNodes),
			"maxNodes":              llx.IntData(rec.MaxNodes),
			"currentNodes":          llx.IntData(rec.CurrentNodes),
			"availableNodes":        llx.IntData(rec.AvailableNodes),
			"autoscale":             llx.BoolData(rec.Autoscale),
			"antiAffinity":          llx.BoolData(rec.AntiAffinity),
			"monthlyBillingEnabled": llx.BoolData(rec.MonthlyBilled),
			"availabilityZones":     llx.ArrayData(strSlice(rec.AvailabilityZones), types.String),
			"status":                llx.StringData(rec.Status),
			"createdAt":             rec.CreatedAt.data(),
			"updatedAt":             rec.UpdatedAt.data(),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}
