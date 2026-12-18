// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"
	"time"

	k8s "github.com/scaleway/scaleway-sdk-go/api/k8s/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

const permK8sReadOnly = "KubernetesReadOnly"

type mqlScalewayK8sClusterInternal struct {
	cacheProjectID        string
	cachePrivateNetworkID string
	cacheNodesGroupID     string
	aclOnce               sync.Once
	cacheACL              []*k8s.ACLRule
	aclErr                error
}

func (r *mqlScaleway) k8sClusters() ([]any, error) {
	api := k8s.NewAPI(conn(r.MqlRuntime).Client())
	org := conn(r.MqlRuntime).OrganizationID()
	clusters, err := listAllRegions(r.MqlRuntime, api.Regions(), permK8sReadOnly, func(rg scw.Region) ([]*k8s.Cluster, error) {
		resp, err := api.ListClusters(&k8s.ListClustersRequest{Region: rg, OrganizationID: &org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Clusters, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(clusters))
	for _, c := range clusters {
		if c == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.k8s.cluster", clusterArgs(c))
		if err != nil {
			return nil, err
		}
		mc := res.(*mqlScalewayK8sCluster)
		mc.cacheProjectID = c.ProjectID
		mc.cachePrivateNetworkID = strPtr(c.PrivateNetworkID)
		mc.cacheNodesGroupID = c.IamNodesGroupID
		out = append(out, res)
	}
	return out, nil
}

func clusterArgs(c *k8s.Cluster) map[string]*llx.RawData {
	// Without a maintenance window nothing is known about it, so start hour
	// and day stay null rather than reading as midnight.
	autoUpgrade, startHour, day := false, llx.NilData, llx.NilData
	if c.AutoUpgrade != nil {
		autoUpgrade = c.AutoUpgrade.Enabled
		if w := c.AutoUpgrade.MaintenanceWindow; w != nil {
			startHour = llx.IntData(int64(w.StartHour))
			day = llx.StringData(string(w.Day))
		}
	}
	return map[string]*llx.RawData{
		"__id":                                  llx.StringData("scaleway.k8s.cluster/" + string(c.Region) + "/" + c.ID),
		"id":                                    llx.StringData(c.ID),
		"name":                                  llx.StringData(c.Name),
		"description":                           llx.StringData(c.Description),
		"type":                                  llx.StringData(c.Type),
		"region":                                llx.StringData(string(c.Region)),
		"version":                               llx.StringData(c.Version),
		"upgradeAvailable":                      llx.BoolData(c.UpgradeAvailable),
		"autoUpgradeEnabled":                    llx.BoolData(autoUpgrade),
		"autoUpgradeMaintenanceWindowStartHour": startHour,
		"autoUpgradeMaintenanceWindowDay":       day,
		"cni":                                   llx.StringData(enumString(c.Cni)),
		"status":                                llx.StringData(enumString(c.Status)),
		"tags":                                  llx.ArrayData(tagsToAny(c.Tags), types.String),
		"apiserverUrl":                          llx.StringData(c.ClusterURL),
		"wildcardDns":                           llx.StringData(c.DNSWildcard),
		"apiserverCertSans":                     llx.ArrayData(strsToAny(c.ApiserverCertSans), types.String),
		"featureGates":                          llx.ArrayData(strsToAny(c.FeatureGates), types.String),
		"admissionPlugins":                      llx.ArrayData(strsToAny(c.AdmissionPlugins), types.String),
		"openIdConnectConfig":                   oidcDict(c.OpenIDConnectConfig),
		"podCidr":                               llx.StringData(ipNetString(c.PodCidr)),
		"serviceCidr":                           llx.StringData(ipNetString(c.ServiceCidr)),
		"createdAt":                             llx.TimeDataPtr(c.CreatedAt),
		"updatedAt":                             llx.TimeDataPtr(c.UpdatedAt),
	}
}

// oidcDict maps the OpenID Connect settings, or null when the cluster has
// none (the API returns an empty issuer).
func oidcDict(o *k8s.ClusterOpenIDConnectConfig) *llx.RawData {
	if o == nil || o.IssuerURL == "" {
		return llx.NilData
	}
	return llx.DictData(map[string]any{
		"issuerUrl":      o.IssuerURL,
		"clientId":       o.ClientID,
		"usernameClaim":  o.UsernameClaim,
		"usernamePrefix": o.UsernamePrefix,
		"groupsClaim":    strsToAny(o.GroupsClaim),
		"groupsPrefix":   o.GroupsPrefix,
		"requiredClaim":  strsToAny(o.RequiredClaim),
	})
}

func (r *mqlScalewayK8sCluster) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayK8sCluster) privateNetwork() (*mqlScalewayVpcPrivateNetwork, error) {
	return setPrivateNetwork(r.MqlRuntime, &r.PrivateNetwork, r.cachePrivateNetworkID)
}

// k8sClusters lists the clusters attached to the Private Network.
func (r *mqlScalewayVpcPrivateNetwork) k8sClusters() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	clusters := rt.GetK8sClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	return filterList(clusters.Data, func(c *mqlScalewayK8sCluster) bool {
		return c.cachePrivateNetworkID != "" && c.cachePrivateNetworkID == r.Id.Data
	}), nil
}

func (r *mqlScalewayK8sCluster) iamNodesGroup() (*mqlScalewayIamGroup, error) {
	g, ok, err := groupByID(r.MqlRuntime, r.cacheNodesGroupID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.IamNodesGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return g, nil
}

// versionInfo looks the cluster's version up in the region's version
// catalog, listed once per region and connection.
func (r *mqlScalewayK8sCluster) versionInfo() (*k8s.Version, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	versions, err := rt.k8sVersions(scw.Region(r.Region.Data))
	if err != nil {
		return nil, err
	}
	return findVersion(versions, r.Version.Data), nil
}

// findVersion returns the catalog entry of a Kubernetes version, or nil
// when the catalog no longer lists it.
func findVersion(versions []*k8s.Version, name string) *k8s.Version {
	for _, v := range versions {
		if v != nil && v.Name == name {
			return v
		}
	}
	return nil
}

func (r *mqlScalewayK8sCluster) versionDeprecatedAt() (*time.Time, error) {
	v, err := r.versionInfo()
	if err != nil {
		return nil, err
	}
	if v == nil || v.DeprecatedAt == nil {
		r.VersionDeprecatedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return v.DeprecatedAt, nil
}

func (r *mqlScalewayK8sCluster) versionEndOfLifeAt() (*time.Time, error) {
	v, err := r.versionInfo()
	if err != nil {
		return nil, err
	}
	if v == nil || v.EndOfLifeAt == nil {
		r.VersionEndOfLifeAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return v.EndOfLifeAt, nil
}

// k8sVersions lists the version catalog of a region once per connection. A
// refusal is kept too, so the clusters of a region the key cannot read do
// not each ask again; a transient failure is retried by the next caller.
func (r *mqlScaleway) k8sVersions(region scw.Region) ([]*k8s.Version, error) {
	return r.k8sVersionCatalog.get(region, func() ([]*k8s.Version, error) {
		resp, err := k8s.NewAPI(conn(r.MqlRuntime).Client()).ListVersions(&k8s.ListVersionsRequest{Region: region})
		if err != nil {
			return nil, classifyError(err, permK8sReadOnly)
		}
		return resp.Versions, nil
	})
}

func (r *mqlScalewayK8sCluster) fetchACL() ([]*k8s.ACLRule, error) {
	r.aclOnce.Do(func() {
		resp, err := k8s.NewAPI(conn(r.MqlRuntime).Client()).ListClusterACLRules(&k8s.ListClusterACLRulesRequest{
			Region:    scw.Region(r.Region.Data),
			ClusterID: r.Id.Data,
		}, scw.WithAllPages())
		if err != nil {
			r.aclErr = classifyError(err, permK8sReadOnly)
			return
		}
		r.cacheACL = resp.Rules
	})
	return r.cacheACL, r.aclErr
}

func (r *mqlScalewayK8sCluster) aclRules() ([]any, error) {
	rules, err := r.fetchACL()
	if err != nil {
		return nil, err
	}
	return aclRulesToDicts(rules), nil
}

func aclRulesToDicts(rules []*k8s.ACLRule) []any {
	out := make([]any, 0, len(rules))
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		ip := ""
		if rule.IP != nil {
			ip = ipNetString(*rule.IP)
		}
		out = append(out, map[string]any{
			"ip":             ip,
			"scalewayRanges": rule.ScalewayRanges != nil && *rule.ScalewayRanges,
			"description":    rule.Description,
		})
	}
	return out
}

func (r *mqlScalewayK8sCluster) apiServerOpenToInternet() (bool, error) {
	rules, err := r.fetchACL()
	if err != nil {
		return false, err
	}
	return aclOpenToInternet(rules), nil
}

// aclOpenToInternet reports an ACL rule for 0.0.0.0/0 or ::/0.
func aclOpenToInternet(rules []*k8s.ACLRule) bool {
	for _, rule := range rules {
		if rule != nil && rule.IP != nil && isWorldRange(*rule.IP) {
			return true
		}
	}
	return false
}

// ---- pools ----

type mqlScalewayK8sPoolInternal struct {
	cacheCluster          *mqlScalewayK8sCluster
	cacheSecurityGroupID  string
	cachePrivateNetworkID string
}

func (r *mqlScalewayK8sCluster) pools() ([]any, error) {
	resp, err := k8s.NewAPI(conn(r.MqlRuntime).Client()).ListPools(&k8s.ListPoolsRequest{
		Region:    scw.Region(r.Region.Data),
		ClusterID: r.Id.Data,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permK8sReadOnly)
	}
	out := make([]any, 0, len(resp.Pools))
	for _, p := range resp.Pools {
		if p == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.k8s.pool", poolArgs(p))
		if err != nil {
			return nil, err
		}
		mp := res.(*mqlScalewayK8sPool)
		mp.cacheCluster = r
		mp.cacheSecurityGroupID = p.SecurityGroupID
		mp.cachePrivateNetworkID = strPtr(p.PrivateNetworkID)
		out = append(out, res)
	}
	return out, nil
}

func poolArgs(p *k8s.Pool) map[string]*llx.RawData {
	// Without an upgrade policy in the answer both values are unknown.
	maxUnavailable, maxSurge := llx.NilData, llx.NilData
	if p.UpgradePolicy != nil {
		maxUnavailable = llx.IntData(int64(p.UpgradePolicy.MaxUnavailable))
		maxSurge = llx.IntData(int64(p.UpgradePolicy.MaxSurge))
	}
	rootSize := llx.NilData
	if p.RootVolumeSize != nil {
		rootSize = llx.IntData(sizeInGB(*p.RootVolumeSize))
	}
	taints := make([]any, 0, len(p.Taints))
	for _, t := range p.Taints {
		if t != nil {
			taints = append(taints, map[string]any{"key": t.Key, "value": t.Value, "effect": string(t.Effect)})
		}
	}
	return map[string]*llx.RawData{
		"__id":                        llx.StringData("scaleway.k8s.pool/" + string(p.Region) + "/" + p.ID),
		"id":                          llx.StringData(p.ID),
		"name":                        llx.StringData(p.Name),
		"zone":                        llx.StringData(string(p.Zone)),
		"region":                      llx.StringData(string(p.Region)),
		"version":                     llx.StringData(p.Version),
		"status":                      llx.StringData(enumString(p.Status)),
		"nodeType":                    llx.StringData(p.NodeType),
		"size":                        llx.IntData(int64(p.Size)),
		"minSize":                     llx.IntData(int64(p.MinSize)),
		"maxSize":                     llx.IntData(int64(p.MaxSize)),
		"autoscaling":                 llx.BoolData(p.Autoscaling),
		"autohealing":                 llx.BoolData(p.Autohealing),
		"containerRuntime":            llx.StringData(enumString(p.ContainerRuntime)),
		"publicIpDisabled":            llx.BoolData(p.PublicIPDisabled),
		"rootVolumeType":              llx.StringData(string(p.RootVolumeType)),
		"rootVolumeSizeGb":            rootSize,
		"upgradePolicyMaxUnavailable": maxUnavailable,
		"upgradePolicyMaxSurge":       maxSurge,
		"kubeletArgs":                 llx.MapData(strMapToAny(p.KubeletArgs), types.String),
		"labels":                      llx.MapData(strMapToAny(p.Labels), types.String),
		"taints":                      llx.ArrayData(taints, types.Dict),
		"tags":                        llx.ArrayData(tagsToAny(p.Tags), types.String),
		"createdAt":                   llx.TimeDataPtr(p.CreatedAt),
		"updatedAt":                   llx.TimeDataPtr(p.UpdatedAt),
	}
}

func strMapToAny(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (r *mqlScalewayK8sPool) cluster() (*mqlScalewayK8sCluster, error) {
	if r.cacheCluster == nil {
		r.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.cacheCluster, nil
}

func (r *mqlScalewayK8sPool) securityGroup() (*mqlScalewayInstanceSecurityGroup, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	groups := rt.GetInstanceSecurityGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	g, ok, err := lookupByID(r.MqlRuntime, groups.Data, r.cacheSecurityGroupID, func(g *mqlScalewayInstanceSecurityGroup) string { return g.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.SecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return g, nil
}

func (r *mqlScalewayK8sPool) privateNetwork() (*mqlScalewayVpcPrivateNetwork, error) {
	return setPrivateNetwork(r.MqlRuntime, &r.PrivateNetwork, r.cachePrivateNetworkID)
}
