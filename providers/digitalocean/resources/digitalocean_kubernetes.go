// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// ----- Maintenance window -----

// kubernetesMaintenanceArgs maps a cluster's maintenance policy. The day is
// reported by name (monday through sunday, or any) rather than by the SDK's
// ordinal.
func kubernetesMaintenanceArgs(clusterID string, mp *godo.KubernetesMaintenancePolicy) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.kubernetes.cluster.maintenanceSchedule", clusterID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":      llx.StringData(id),
		"day":       llx.StringData(mp.Day.String()),
		"startTime": stringOrNull(mp.StartTime),
		"duration":  stringOrNull(mp.Duration),
	}, nil
}

func (r *mqlDigitaloceanKubernetesCluster) maintenanceSchedule() (*mqlDigitaloceanKubernetesClusterMaintenanceSchedule, error) {
	if r.cacheMaintenancePolicy == nil {
		r.MaintenanceSchedule.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args, err := kubernetesMaintenanceArgs(r.Id.Data, r.cacheMaintenancePolicy)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "digitalocean.kubernetes.cluster.maintenanceSchedule", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanKubernetesClusterMaintenanceSchedule), nil
}

// ----- Resources the cluster created -----

// fetchAssociated returns the volumes, volume snapshots, and load balancers
// the cluster created, read once.
func (r *mqlDigitaloceanKubernetesCluster) fetchAssociated() (*godo.KubernetesAssociatedResources, error) {
	r.associatedOnce.Do(func() {
		conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
		r.associatedValue, _, r.associatedErr = conn.Client().Kubernetes.ListAssociatedResourcesForDeletion(context.Background(), r.Id.Data)
		if r.associatedErr != nil {
			r.associatedErr = classifyDoError(r.associatedErr)
		}
	})
	return r.associatedValue, r.associatedErr
}

// associatedIDs returns the ids of a list of associated resources, skipping
// nil entries and empty ids.
func associatedIDs(items []*godo.AssociatedResource) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		if it == nil || it.ID == "" {
			continue
		}
		out = append(out, it.ID)
	}
	return out
}

func (r *mqlDigitaloceanKubernetesCluster) volumes() ([]any, error) {
	assoc, err := r.fetchAssociated()
	if err != nil {
		return nil, err
	}
	if assoc == nil {
		return []any{}, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.volumesByIDs(associatedIDs(assoc.Volumes))
}

func (r *mqlDigitaloceanKubernetesCluster) volumeSnapshots() ([]any, error) {
	assoc, err := r.fetchAssociated()
	if err != nil {
		return nil, err
	}
	if assoc == nil {
		return []any{}, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.snapshotsByIDs(associatedIDs(assoc.VolumeSnapshots))
}

func (r *mqlDigitaloceanKubernetesCluster) loadBalancers() ([]any, error) {
	assoc, err := r.fetchAssociated()
	if err != nil {
		return nil, err
	}
	if assoc == nil {
		return []any{}, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ids := associatedIDs(assoc.LoadBalancers)
	uids := make([]any, len(ids))
	for i, id := range ids {
		uids[i] = id
	}
	return parent.loadBalancerByUIDs(uids)
}

// ----- Status messages -----

// kubernetesStatusMessageArgs maps one status message. Two messages can share
// a timestamp, so the position in the response is part of the key.
func kubernetesStatusMessageArgs(clusterID string, pos int, m *godo.KubernetesClusterStatusMessage) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.kubernetes.statusMessage", clusterID, strconv.Itoa(pos))
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":      llx.StringData(id),
		"message":   llx.StringData(m.Message),
		"timestamp": timeOrNull(m.Timestamp),
	}, nil
}

func (r *mqlDigitaloceanKubernetesCluster) statusMessages() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	msgs, _, err := conn.Client().Kubernetes.GetClusterStatusMessages(context.Background(), r.Id.Data, nil)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(msgs))
	for i, m := range msgs {
		if m == nil {
			continue
		}
		args, err := kubernetesStatusMessageArgs(r.Id.Data, i, m)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.kubernetes.statusMessage", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// ----- Node pool taints -----

// kubernetesTaintArgs maps one node pool taint. A key may carry one taint per
// effect, so the key alone does not identify a taint; its position does.
func kubernetesTaintArgs(clusterID, poolID string, pos int, t godo.Taint) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.kubernetes.nodePool.taint", clusterID, poolID, strconv.Itoa(pos))
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":   llx.StringData(id),
		"key":    llx.StringData(t.Key),
		"value":  stringOrNull(t.Value),
		"effect": llx.StringData(t.Effect),
	}, nil
}

// kubernetesNodePoolTaints builds the taint resources of a node pool.
func kubernetesNodePoolTaints(runtime *plugin.Runtime, clusterID string, np *godo.KubernetesNodePool) ([]any, error) {
	out := make([]any, 0, len(np.Taints))
	for i, t := range np.Taints {
		args, err := kubernetesTaintArgs(clusterID, np.ID, i, t)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(runtime, "digitalocean.kubernetes.nodePool.taint", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
