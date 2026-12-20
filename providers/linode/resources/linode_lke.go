// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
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
