// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

type mqlLinodeLkeClusterInternal struct {
	aclLock    sync.Mutex
	aclFetched bool
	cacheACL   *linodego.LKEClusterControlPlaneACL
}

func (r *mqlLinode) lkeClusters() ([]any, error) {
	clusters, err := conn(r.MqlRuntime).Client().ListLKEClusters(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeLKE)
	}
	out := make([]any, 0, len(clusters))
	for i := range clusters {
		c := clusters[i]
		res, err := CreateResource(r.MqlRuntime, "linode.lkeCluster", map[string]*llx.RawData{
			"__id":             llx.StringData(fmt.Sprintf("linode.lkeCluster/%d", c.ID)),
			"id":               llx.IntData(c.ID),
			"label":            llx.StringData(c.Label),
			"region":           llx.StringData(c.Region),
			"status":           llx.StringData(string(c.Status)),
			"k8sVersion":       llx.StringData(c.K8sVersion),
			"tier":             optString(c.Tier),
			"tags":             strArrayData(c.Tags),
			"createdAt":        llx.TimeDataPtr(c.Created),
			"updatedAt":        llx.TimeDataPtr(c.Updated),
			"highAvailability": llx.BoolData(c.ControlPlane.HighAvailability),
			"auditLogsEnabled": llx.BoolData(c.ControlPlane.AuditLogsEnabled),
			"aplEnabled":       llx.BoolData(c.APLEnabled),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlLinodeLkeCluster) id() (string, error) {
	return fmt.Sprintf("linode.lkeCluster/%d", r.Id.Data), nil
}

// fetchACL reads the control plane ACL once and shares it between the three
// fields that expose it. A failed read is not remembered, so a rate limit or
// an outage does not stick to the cluster for the whole scan.
func (r *mqlLinodeLkeCluster) fetchACL() (*linodego.LKEClusterControlPlaneACL, error) {
	r.aclLock.Lock()
	defer r.aclLock.Unlock()
	if r.aclFetched {
		return r.cacheACL, nil
	}
	res, err := conn(r.MqlRuntime).Client().GetLKEClusterControlPlaneACL(ctx(), int(r.Id.Data))
	if err != nil {
		return nil, classifyError(err, scopeLKE)
	}
	r.aclFetched = true
	r.cacheACL = &res.ACL
	return r.cacheACL, nil
}

func (r *mqlLinodeLkeCluster) controlPlaneAclEnabled() (bool, error) {
	acl, err := r.fetchACL()
	if err != nil {
		return false, err
	}
	return acl.Enabled, nil
}

func (r *mqlLinodeLkeCluster) controlPlaneAclIpv4() ([]any, error) {
	acl, err := r.fetchACL()
	if err != nil {
		return nil, err
	}
	if acl.Addresses == nil {
		return []any{}, nil
	}
	return strSlice(acl.Addresses.IPv4), nil
}

func (r *mqlLinodeLkeCluster) controlPlaneAclIpv6() ([]any, error) {
	acl, err := r.fetchACL()
	if err != nil {
		return nil, err
	}
	if acl.Addresses == nil {
		return []any{}, nil
	}
	return strSlice(acl.Addresses.IPv6), nil
}

// aclUnrestricted reports whether a control plane ACL lets any address reach
// the API server: the ACL is off, or it allows a network with a /0 prefix.
// An enabled ACL with no addresses allows nobody. A nil ACL is null: nothing
// was read.
func aclUnrestricted(acl *linodego.LKEClusterControlPlaneACL) *llx.RawData {
	if acl == nil {
		return llx.NilData
	}
	if !acl.Enabled {
		return llx.BoolData(true)
	}
	if acl.Addresses == nil {
		return llx.BoolData(false)
	}
	for _, list := range [][]string{acl.Addresses.IPv4, acl.Addresses.IPv6} {
		for _, addr := range list {
			if p, err := netip.ParsePrefix(strings.TrimSpace(addr)); err == nil && p.Bits() == 0 {
				return llx.BoolData(true)
			}
		}
	}
	return llx.BoolData(false)
}

func (r *mqlLinodeLkeCluster) controlPlaneAclUnrestricted() (bool, error) {
	acl, err := r.fetchACL()
	if err != nil {
		return false, err
	}
	v := aclUnrestricted(acl)
	if v.Value == nil {
		r.ControlPlaneAclUnrestricted.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return v.Value.(bool), nil
}

func (r *mqlLinodeLkeCluster) apiEndpoints() ([]any, error) {
	endpoints, err := conn(r.MqlRuntime).Client().ListLKEClusterAPIEndpoints(ctx(), int(r.Id.Data), allPages())
	if err != nil {
		return nil, classifyError(err, scopeLKE)
	}
	out := make([]any, 0, len(endpoints))
	for _, e := range endpoints {
		out = append(out, e.Endpoint)
	}
	return out, nil
}

// LKE tiers, each with its own list of Kubernetes versions.
const (
	lkeTierStandard   = "standard"
	lkeTierEnterprise = "enterprise"
)

// lkeVersionCatalog is the answer to one read of a tier's Kubernetes
// versions: the version ids, or the error of the read.
type lkeVersionCatalog struct {
	ids []string
	err error
}

// lkeVersions returns the Kubernetes versions LKE offers for a tier. Each
// tier is read once per connection and shared by every cluster. A failed
// read is kept too, so a refused call is made once and not once per cluster.
// ok is false for a tier that has no version list to ask for, which includes
// a cluster that reports no tier: it is not judged against another tier's
// versions.
func (r *mqlLinode) lkeVersions(tier string) (ids []string, ok bool, err error) {
	if tier != lkeTierStandard && tier != lkeTierEnterprise {
		return nil, false, nil
	}
	r.lkeVersionsLock.Lock()
	defer r.lkeVersionsLock.Unlock()
	if cat, found := r.lkeVersionsByTier[tier]; found {
		return cat.ids, true, cat.err
	}
	cat := &lkeVersionCatalog{}
	client := conn(r.MqlRuntime).Client()
	if tier == lkeTierStandard {
		versions, lerr := client.ListLKEVersions(ctx(), allPages())
		cat.err = classifyError(lerr, scopeLKE)
		for _, v := range versions {
			cat.ids = append(cat.ids, v.ID)
		}
	} else {
		versions, lerr := client.ListLKETierVersions(ctx(), tier, allPages())
		cat.err = classifyError(lerr, scopeLKE)
		for _, v := range versions {
			cat.ids = append(cat.ids, v.ID)
		}
	}
	if cat.err != nil {
		cat.ids = nil
	}
	if r.lkeVersionsByTier == nil {
		r.lkeVersionsByTier = map[string]*lkeVersionCatalog{}
	}
	r.lkeVersionsByTier[tier] = cat
	return cat.ids, true, cat.err
}

// k8sVersionOffered reports whether a list of offered versions holds the
// cluster's version. Null when the list is empty or the cluster has no
// version: neither says the version was withdrawn.
func k8sVersionOffered(version string, offered []string) *llx.RawData {
	if version == "" || len(offered) == 0 {
		return llx.NilData
	}
	for _, id := range offered {
		if id == version {
			return llx.BoolData(true)
		}
	}
	return llx.BoolData(false)
}

// parseK8sVersion reads the numbers of a version id such as `1.31`,
// `1.31.8` or `v1.31.8+lke5`: major, minor, patch and the number that ends
// the build suffix. Absent parts are 0. ok is false when the id has no
// numeric major and minor.
func parseK8sVersion(id string) (v [4]int, ok bool) {
	core, build, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(id), "v"), "+")
	parts := strings.Split(core, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [4]int{}, false
		}
		v[i] = n
	}
	digits := len(build)
	for digits > 0 && build[digits-1] >= '0' && build[digits-1] <= '9' {
		digits--
	}
	if n, err := strconv.Atoi(build[digits:]); err == nil {
		v[3] = n
	}
	return v, true
}

// latestK8sVersion returns the highest version id of a list, comparing the
// numbers and not the text, so 1.10 is above 1.9. Ids that do not parse are
// skipped. Empty when the list holds no id that parses.
func latestK8sVersion(offered []string) string {
	best, bestID := [4]int{}, ""
	for _, id := range offered {
		v, ok := parseK8sVersion(id)
		if !ok {
			continue
		}
		if bestID == "" || compareVersions(v, best) > 0 {
			best, bestID = v, id
		}
	}
	return bestID
}

func compareVersions(a, b [4]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] > b[i] {
				return 1
			}
			return -1
		}
	}
	return 0
}

// offeredVersions returns the versions LKE offers for the cluster's tier.
// ok is false when the tier has no list to compare against.
func (r *mqlLinodeLkeCluster) offeredVersions() ([]string, bool, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, false, err
	}
	return rt.lkeVersions(r.Tier.Data)
}

func (r *mqlLinodeLkeCluster) k8sVersionSupported() (bool, error) {
	offered, ok, err := r.offeredVersions()
	if err != nil {
		return false, err
	}
	v := llx.NilData
	if ok {
		v = k8sVersionOffered(r.K8sVersion.Data, offered)
	}
	if v.Value == nil {
		r.K8sVersionSupported.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return v.Value.(bool), nil
}

func (r *mqlLinodeLkeCluster) latestK8sVersion() (string, error) {
	offered, _, err := r.offeredVersions()
	if err != nil {
		return "", err
	}
	latest := latestK8sVersion(offered)
	if latest == "" {
		r.LatestK8sVersion.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return latest, nil
}

type mqlLinodeLkeClusterNodePoolInternal struct {
	cacheClusterID  int64
	cacheFirewallID *int
	cacheNodeIDs    []int
}

func (r *mqlLinodeLkeCluster) nodePools() ([]any, error) {
	pools, err := conn(r.MqlRuntime).Client().ListLKENodePools(ctx(), int(r.Id.Data), allPages())
	if err != nil {
		return nil, classifyError(err, scopeLKE)
	}
	out := make([]any, 0, len(pools))
	for i := range pools {
		p := pools[i]
		taints := make([]any, 0, len(p.Taints))
		for _, t := range p.Taints {
			taints = append(taints, map[string]any{
				"key":    t.Key,
				"value":  t.Value,
				"effect": string(t.Effect),
			})
		}
		labels := make(map[string]any, len(p.Labels))
		for k, v := range p.Labels {
			labels[k] = v
		}
		var updateStrategy *string
		if p.UpdateStrategy != nil {
			s := string(*p.UpdateStrategy)
			updateStrategy = &s
		}
		res, err := CreateResource(r.MqlRuntime, "linode.lkeCluster.nodePool", map[string]*llx.RawData{
			"__id":              llx.StringData(nodePoolID(r.Id.Data, int64(p.ID))),
			"id":                llx.IntData(p.ID),
			"label":             llx.StringDataPtr(p.Label),
			"type":              llx.StringData(p.Type),
			"count":             llx.IntData(p.Count),
			"tags":              strArrayData(p.Tags),
			"labels":            llx.MapData(labels, types.String),
			"taints":            llx.ArrayData(taints, types.Dict),
			"autoscalerEnabled": llx.BoolData(p.Autoscaler.Enabled),
			"autoscalerMin":     llx.IntData(p.Autoscaler.Min),
			"autoscalerMax":     llx.IntData(p.Autoscaler.Max),
			"diskEncrypted":     enabledFlag(string(p.DiskEncryption)),
			"k8sVersion":        llx.StringDataPtr(p.K8sVersion),
			"updateStrategy":    llx.StringDataPtr(updateStrategy),
		})
		if err != nil {
			return nil, err
		}
		m := res.(*mqlLinodeLkeClusterNodePool)
		m.cacheClusterID = r.Id.Data
		m.cacheFirewallID = p.FirewallID
		for _, n := range p.Linodes {
			if n.InstanceID != 0 {
				m.cacheNodeIDs = append(m.cacheNodeIDs, n.InstanceID)
			}
		}
		out = append(out, m)
	}
	return out, nil
}

// nodePoolID is the cache id of a node pool, scoped by its cluster.
func nodePoolID(clusterID, poolID int64) string {
	return fmt.Sprintf("linode.lkeCluster/%d/nodePool/%d", clusterID, poolID)
}

func (r *mqlLinodeLkeClusterNodePool) id() (string, error) {
	return nodePoolID(r.cacheClusterID, r.Id.Data), nil
}

func (r *mqlLinodeLkeClusterNodePool) firewall() (*mqlLinodeFirewall, error) {
	if r.cacheFirewallID == nil || *r.cacheFirewallID == 0 {
		r.Firewall.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	fw, err := firewallByID(r.MqlRuntime, *r.cacheFirewallID)
	if err != nil {
		return nil, err
	}
	if fw == nil {
		r.Firewall.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return fw, nil
}

func (r *mqlLinodeLkeClusterNodePool) nodes() ([]any, error) {
	return instancesByID(r.MqlRuntime, r.cacheNodeIDs)
}
