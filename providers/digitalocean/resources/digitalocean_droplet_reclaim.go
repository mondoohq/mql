// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"time"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// indexPendingReclaims maps droplet id to its estimated reclaim time. An
// entry without a droplet id or a time names nothing that can be reported
// and is skipped; for a droplet listed twice the earlier estimate wins.
func indexPendingReclaims(entries []godo.DropletPendingReclaim) map[int64]time.Time {
	idx := make(map[int64]time.Time, len(entries))
	for _, e := range entries {
		if e.DropletID == 0 || e.EstimatedReclaimAt.IsZero() {
			continue
		}
		id := int64(e.DropletID)
		if prev, ok := idx[id]; ok && !e.EstimatedReclaimAt.Before(prev) {
			continue
		}
		idx[id] = e.EstimatedReclaimAt
	}
	return idx
}

// pendingReclaimByDropletID returns the estimated reclaim time of a spot
// droplet, or nil when none is scheduled. The account-wide report is read
// once per scan, so a query over every droplet costs one paginated call.
func (r *mqlDigitalocean) pendingReclaimByDropletID(dropletID int64) (*time.Time, error) {
	r.pendingReclaimIndexOnce.Do(func() {
		conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
		entries, err := paginate(context.Background(), conn.Client().Droplets.ListPendingReclaim)
		if err != nil {
			r.pendingReclaimIndexErr = classifyDoError(err)
			return
		}
		r.pendingReclaimIndex = indexPendingReclaims(entries)
	})
	if r.pendingReclaimIndexErr != nil {
		return nil, r.pendingReclaimIndexErr
	}
	t, ok := r.pendingReclaimIndex[dropletID]
	if !ok {
		return nil, nil
	}
	return &t, nil
}

func (r *mqlDigitaloceanDroplet) estimatedReclaimAt() (*time.Time, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	t, err := parent.pendingReclaimByDropletID(r.Id.Data)
	if err != nil {
		return nil, err
	}
	if t == nil {
		r.EstimatedReclaimAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return t, nil
}
