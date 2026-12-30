// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	v3 "github.com/exoscale/egoscale/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/exoscale/connection"
	"go.mondoo.com/mql/types"
)

type mqlExoscaleSksClusterInternal struct {
	cacheDefaultSecurityGroupID string
	cacheNodepools              []v3.SKSNodepool
}

// mqlExoscaleInternal holds the per-zone catalog of SKS versions, so every
// cluster of a zone shares one list-sks-cluster-versions call.
type mqlExoscaleInternal struct {
	sksVersionsLock sync.Mutex
	sksVersions     map[string]sksVersionCatalog
}

// sksVersionCatalog is one zone's answer to list-sks-cluster-versions. A
// failed call is kept too, so a refusal is asked once and not per cluster.
type sksVersionCatalog struct {
	versions []string
	err      error
}

func (r *mqlExoscaleSksCluster) id() (string, error) {
	return "exoscale.sks.cluster/" + r.Id.Data, nil
}

func (r *mqlExoscale) sksClusters() ([]any, error) {
	items, err := listAllZones(r.MqlRuntime, "list-sks-clusters", func(c *v3.Client) ([]v3.SKSCluster, error) {
		res, err := c.ListSKSClusters(ctx())
		if err != nil {
			return nil, err
		}
		return res.SKSClusters, nil
	})
	if err != nil {
		return nil, err
	}
	filters := conn(r.MqlRuntime).Filters
	out := make([]any, 0, len(items))
	for _, it := range items {
		if filters.IsFilteredOut(it.item.Labels) {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "exoscale.sks.cluster", sksClusterArgs(it.zone, it.item))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlExoscaleSksCluster)
		if it.item.DefaultSecurityGroupID != nil {
			m.cacheDefaultSecurityGroupID = string(*it.item.DefaultSecurityGroupID)
		}
		m.cacheNodepools = it.item.Nodepools
		out = append(out, m)
	}
	return out, nil
}

func sksClusterArgs(zone string, c v3.SKSCluster) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":              llx.StringData("exoscale.sks.cluster/" + string(c.ID)),
		"id":                llx.StringData(string(c.ID)),
		"zone":              llx.StringData(zone),
		"name":              llx.StringData(c.Name),
		"description":       llx.StringData(c.Description),
		"version":           llx.StringData(c.Version),
		"state":             llx.StringData(string(c.State)),
		"created":           timeData(c.CreatedAT),
		"endpoint":          llx.StringData(c.Endpoint),
		"labels":            labelData(c.Labels),
		"level":             llx.StringData(string(c.Level)),
		"cni":               llx.StringData(string(c.Cni)),
		"autoUpgrade":       boolData(c.AutoUpgrade),
		"enableKubeProxy":   boolData(c.EnableKubeProxy),
		"enableOperatorsCa": boolData(c.EnableOperatorsCA),
		"featureGates":      stringArrayData(c.FeatureGates),
		"addons":            stringArrayData(c.Addons),
		// A cluster created without an allow-list reports 0.0.0.0/0; an
		// absent list is null rather than an empty "nothing allowed".
		"allowedNetworks":    llx.NilData,
		"auditEnabled":       llx.BoolFalse,
		"auditEndpoint":      llx.StringData(""),
		"oidcIssuerUrl":      llx.StringData(""),
		"oidcClientId":       llx.StringData(""),
		"oidcUsernameClaim":  llx.StringData(""),
		"oidcUsernamePrefix": llx.StringData(""),
		"oidcGroupsClaim":    llx.StringData(""),
		"oidcGroupsPrefix":   llx.StringData(""),
		"oidcRequiredClaim":  llx.MapData(map[string]any{}, types.String),
	}
	if c.AllowedNetworks != nil {
		args["allowedNetworks"] = stringArrayData([]string(*c.AllowedNetworks))
	}
	if a := c.Audit; a != nil {
		// An audit block without the flag set reads as disabled.
		args["auditEnabled"] = llx.BoolData(a.Enabled != nil && *a.Enabled)
		args["auditEndpoint"] = llx.StringData(string(a.Endpoint))
	}
	if o := c.Oidc; o != nil {
		args["oidcIssuerUrl"] = llx.StringData(o.IssuerURL)
		args["oidcClientId"] = llx.StringData(o.ClientID)
		args["oidcUsernameClaim"] = llx.StringData(o.UsernameClaim)
		args["oidcUsernamePrefix"] = llx.StringData(o.UsernamePrefix)
		args["oidcGroupsClaim"] = llx.StringData(o.GroupsClaim)
		args["oidcGroupsPrefix"] = llx.StringData(o.GroupsPrefix)
		args["oidcRequiredClaim"] = labelData(o.RequiredClaim)
	}
	return args
}

func initExoscaleSksCluster(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id := stringArg(args, "id")
	if id == "" {
		id = connection.AssetOption(conn(runtime).Conf, connection.OptionSksCluster)
	}
	if id == "" {
		return nil, nil, fmt.Errorf("exoscale.sks.cluster requires an id, for example exoscale.sks.cluster(id: \"<uuid>\")")
	}
	ns, err := root(runtime)
	if err != nil {
		return nil, nil, err
	}
	list := ns.GetSksClusters()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	if c, ok := pickOneByID(list.Data, id, func(c *mqlExoscaleSksCluster) string { return c.Id.Data }); ok {
		return args, c, nil
	}
	return nil, nil, fmt.Errorf("exoscale.sks.cluster with id %q not found", id)
}

func (r *mqlExoscaleSksCluster) defaultSecurityGroup() (*mqlExoscaleSecurityGroup, error) {
	if r.cacheDefaultSecurityGroupID == "" {
		nullResource(&r.DefaultSecurityGroup)
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "exoscale.securityGroup", map[string]*llx.RawData{
		"id": llx.StringData(r.cacheDefaultSecurityGroupID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlExoscaleSecurityGroup), nil
}

func (r *mqlExoscaleSksCluster) organization() (*mqlExoscaleOrganization, error) {
	return organizationResource(r.MqlRuntime)
}

type mqlExoscaleSksNodepoolInternal struct {
	cacheCluster              *mqlExoscaleSksCluster
	cacheInstanceType         *v3.InstanceType
	cacheTemplateID           string
	cacheInstancePoolID       string
	cacheSecurityGroupIDs     []string
	cachePrivateNetworkIDs    []string
	cacheAntiAffinityGroupIDs []string
	cacheVpcSubnetIDs         []string
}

func (r *mqlExoscaleSksCluster) nodepools() ([]any, error) {
	out := make([]any, 0, len(r.cacheNodepools))
	for _, np := range r.cacheNodepools {
		res, err := CreateResource(r.MqlRuntime, "exoscale.sks.nodepool", nodepoolArgs(r.Zone.Data, np))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlExoscaleSksNodepool)
		m.cacheCluster = r
		m.cacheInstanceType = np.InstanceType
		if np.Template != nil {
			m.cacheTemplateID = string(np.Template.ID)
		}
		if np.InstancePool != nil {
			m.cacheInstancePoolID = string(np.InstancePool.ID)
		}
		m.cacheSecurityGroupIDs = uuidStrings(np.SecurityGroups, func(s v3.SecurityGroup) v3.UUID { return s.ID })
		m.cachePrivateNetworkIDs = uuidStrings(np.PrivateNetworks, func(n v3.PrivateNetwork) v3.UUID { return n.ID })
		m.cacheAntiAffinityGroupIDs = uuidStrings(np.AntiAffinityGroups, func(a v3.AntiAffinityGroup) v3.UUID { return a.ID })
		if np.Vpc != nil {
			m.cacheVpcSubnetIDs = uuidStrings(np.Vpc.Subnets, func(s v3.VpcSubnetRef) v3.UUID { return s.ID })
		}
		out = append(out, m)
	}
	return out, nil
}

func nodepoolArgs(zone string, np v3.SKSNodepool) map[string]*llx.RawData {
	taints := make(map[string]any, len(np.Taints))
	for k, t := range np.Taints {
		taints[k] = t.Value + ":" + string(t.Effect)
	}
	args := map[string]*llx.RawData{
		"__id":                      llx.StringData("exoscale.sks.nodepool/" + string(np.ID)),
		"id":                        llx.StringData(string(np.ID)),
		"zone":                      llx.StringData(zone),
		"name":                      llx.StringData(np.Name),
		"description":               llx.StringData(np.Description),
		"size":                      llx.IntData(np.Size),
		"state":                     llx.StringData(string(np.State)),
		"version":                   llx.StringData(np.Version),
		"created":                   timeData(np.CreatedAT),
		"labels":                    labelData(np.Labels),
		"taints":                    llx.MapData(taints, types.String),
		"diskSize":                  llx.IntData(np.DiskSize),
		"instancePrefix":            llx.StringData(np.InstancePrefix),
		"publicIpAssignment":        llx.StringData(string(np.PublicIPAssignment)),
		"kubeletMaxPods":            llx.IntDataPtr(np.KubeletMaxPods),
		"addons":                    stringArrayData(np.Addons),
		"ipForwarding":              boolData(np.IPForwarding),
		"kubeReserved":              reservedResourcesData(np.KubeReserved),
		"systemReserved":            reservedResourcesData(np.SystemReserved),
		"cpuManagerPolicy":          llx.NilData,
		"cpuManagerPolicyOptions":   llx.NilData,
		"cpuManagerReconcilePeriod": llx.NilData,
	}
	if cm := np.CPUManager; cm != nil {
		args["cpuManagerPolicy"] = llx.StringData(string(cm.Policy))
		args["cpuManagerPolicyOptions"] = stringArrayData(cm.PolicyOptions)
		args["cpuManagerReconcilePeriod"] = llx.StringData(cm.ReconcilePeriod)
	}
	return args
}

// reservedResourcesData renders a kubelet reservation as a map of the
// resources it sets; an absent or empty reservation is null.
func reservedResourcesData(r *v3.ReservedResources) *llx.RawData {
	if r == nil {
		return llx.NilData
	}
	out := map[string]any{}
	if r.CPU != "" {
		out["cpu"] = r.CPU
	}
	if r.Memory != "" {
		out["memory"] = r.Memory
	}
	if r.EphemeralStorage != "" {
		out["ephemeral-storage"] = r.EphemeralStorage
	}
	if len(out) == 0 {
		return llx.NilData
	}
	return llx.MapData(out, types.String)
}

func (r *mqlExoscaleSksNodepool) cluster() (*mqlExoscaleSksCluster, error) {
	if r.cacheCluster == nil {
		nullResource(&r.Cluster)
		return nil, nil
	}
	return r.cacheCluster, nil
}

func (r *mqlExoscaleSksNodepool) instanceType() (*mqlExoscaleComputeInstanceType, error) {
	return resolveInstanceType(r.MqlRuntime, r.cacheInstanceType, &r.InstanceType)
}

func (r *mqlExoscaleSksNodepool) template() (*mqlExoscaleComputeTemplate, error) {
	return resolveTemplate(r.MqlRuntime, r.Zone.Data, r.cacheTemplateID, &r.Template)
}

func (r *mqlExoscaleSksNodepool) instancePool() (*mqlExoscaleComputeInstancePool, error) {
	return instancePoolByID(r.MqlRuntime, r.cacheInstancePoolID, &r.InstancePool)
}

func (r *mqlExoscaleSksNodepool) securityGroups() ([]any, error) {
	return securityGroupsByID(r.MqlRuntime, r.cacheSecurityGroupIDs)
}

func (r *mqlExoscaleSksNodepool) privateNetworks() ([]any, error) {
	return privateNetworksByID(r.MqlRuntime, r.cachePrivateNetworkIDs)
}

func (r *mqlExoscaleSksNodepool) antiAffinityGroups() ([]any, error) {
	return antiAffinityGroupsByID(r.MqlRuntime, r.cacheAntiAffinityGroupIDs)
}

func (r *mqlExoscaleSksNodepool) vpcSubnets() ([]any, error) {
	return vpcSubnetsByID(r.MqlRuntime, r.cacheVpcSubnetIDs)
}

// sksClusterVersions returns the Kubernetes versions Exoscale offers for SKS
// clusters in a zone. The catalog is read once per zone and shared by every
// cluster in it.
func sksClusterVersions(runtime *plugin.Runtime, zone string) ([]string, error) {
	ns, err := root(runtime)
	if err != nil {
		return nil, err
	}
	ns.sksVersionsLock.Lock()
	defer ns.sksVersionsLock.Unlock()
	if cached, ok := ns.sksVersions[zone]; ok {
		return cached.versions, cached.err
	}
	z, ok, err := zoneByName(runtime, zone)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("exoscale.sks.cluster: zone %q is not queried by this connection", zone)
	}
	var catalog sksVersionCatalog
	res, err := conn(runtime).ZoneClient(z).ListSKSClusterVersions(ctx())
	if err != nil {
		catalog.err = classifyError(err, "list-sks-cluster-versions")
	} else if res != nil {
		catalog.versions = res.SKSClusterVersions
	}
	if ns.sksVersions == nil {
		ns.sksVersions = map[string]sksVersionCatalog{}
	}
	ns.sksVersions[zone] = catalog
	return catalog.versions, catalog.err
}

func (r *mqlExoscaleSksCluster) versionSupported() (bool, error) {
	catalog, err := sksClusterVersions(r.MqlRuntime, r.Zone.Data)
	if err != nil {
		return false, err
	}
	supported, known := sksVersionSupported(r.Version.Data, catalog)
	if !known {
		r.VersionSupported.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return supported, nil
}

func (r *mqlExoscaleSksCluster) latestAvailableVersion() (string, error) {
	catalog, err := sksClusterVersions(r.MqlRuntime, r.Zone.Data)
	if err != nil {
		return "", err
	}
	latest, ok := sksLatestVersion(catalog)
	if !ok {
		r.LatestAvailableVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return latest, nil
}

// kubernetesVersion is a Kubernetes release number. patch is 0 for a version
// that names only the minor release ("1.31").
type kubernetesVersion struct {
	major, minor, patch int
}

// parseKubernetesVersion reads "1.31.4", "1.31" or either with a leading "v".
// Anything else (a pre-release suffix, a word, a single number) is not a
// version this provider compares, and reports false.
func parseKubernetesVersion(s string) (kubernetesVersion, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	parts := strings.Split(s, ".")
	if len(parts) != 2 && len(parts) != 3 {
		return kubernetesVersion{}, false
	}
	nums := make([]int, len(parts))
	for i, p := range parts {
		if p == "" || strings.TrimLeft(p, "0123456789") != "" {
			return kubernetesVersion{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return kubernetesVersion{}, false
		}
		nums[i] = n
	}
	v := kubernetesVersion{major: nums[0], minor: nums[1]}
	if len(nums) == 3 {
		v.patch = nums[2]
	}
	return v, true
}

// newerThan orders versions by major, minor, then patch.
func (v kubernetesVersion) newerThan(o kubernetesVersion) bool {
	if v.major != o.major {
		return v.major > o.major
	}
	if v.minor != o.minor {
		return v.minor > o.minor
	}
	return v.patch > o.patch
}

// sksVersionSupported reports whether the catalog of offered versions holds
// the minor release of the cluster's version. Support is judged on the minor
// release, not the patch: a control plane upgrades to a new patch only when
// asked to (or with auto-upgrade on), so a cluster can run a patch the
// catalog no longer names while its minor release is still offered. known is
// false when there is nothing to judge by: the cluster's version does not
// parse, or the catalog holds no version that does.
func sksVersionSupported(clusterVersion string, catalog []string) (supported bool, known bool) {
	have, ok := parseKubernetesVersion(clusterVersion)
	if !ok {
		return false, false
	}
	for _, c := range catalog {
		offered, ok := parseKubernetesVersion(c)
		if !ok {
			continue
		}
		known = true
		if offered.major == have.major && offered.minor == have.minor {
			return true, true
		}
	}
	return false, known
}

// sksLatestVersion returns the highest version of the catalog, as the
// catalog spells it. Entries that do not parse are ignored; ok is false when
// none does.
func sksLatestVersion(catalog []string) (latest string, ok bool) {
	var best kubernetesVersion
	for _, c := range catalog {
		v, parsed := parseKubernetesVersion(c)
		if !parsed {
			continue
		}
		if !ok || v.newerThan(best) {
			best, latest, ok = v, c, true
		}
	}
	return latest, ok
}

func (r *mqlExoscaleSksCluster) deprecatedResources() ([]any, error) {
	z, ok, err := zoneByName(r.MqlRuntime, r.Zone.Data)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("exoscale.sks.cluster %s: zone %q is not queried by this connection", r.Id.Data, r.Zone.Data)
	}
	res, err := conn(r.MqlRuntime).ZoneClient(z).ListSKSClusterDeprecatedResources(ctx(), v3.UUID(r.Id.Data))
	if err != nil {
		return nil, classifyError(err, "list-sks-cluster-deprecated-resources")
	}
	return sksDeprecatedResourceRows(res), nil
}

// sksDeprecatedResourceRows renders the deprecated Kubernetes APIs a cluster
// uses as dicts.
func sksDeprecatedResourceRows(in []v3.SKSClusterDeprecatedResource) []any {
	out := make([]any, 0, len(in))
	for _, d := range in {
		out = append(out, map[string]any{
			"group":          d.Group,
			"version":        d.Version,
			"resource":       d.Resource,
			"subresource":    d.Subresource,
			"removedRelease": d.RemovedRelease,
		})
	}
	return out
}

func (r *mqlExoscaleSksCluster) usesDeprecatedResources() (bool, error) {
	list := r.GetDeprecatedResources()
	if list.Error != nil {
		return false, list.Error
	}
	return len(list.Data) > 0, nil
}
