// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: entries without an id or time are skipped, and a droplet listed twice keeps its earlier estimate.
func TestIndexPendingReclaims(t *testing.T) {
	early := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	late := early.Add(time.Hour)
	idx := indexPendingReclaims([]godo.DropletPendingReclaim{
		{DropletID: 1, EstimatedReclaimAt: late},
		{DropletID: 1, EstimatedReclaimAt: early},
		{DropletID: 2},
		{EstimatedReclaimAt: early},
	})
	assert.Equal(t, map[int64]time.Time{1: early}, idx)
}

// Synthetic: the account-wide report in the shape of godo's dropletPendingReclaimRoot; a droplet absent from it reads null.
func TestDropletEstimatedReclaimAt(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/reports/droplet_pending_reclaim": {200, `{"pending_reclaim":[{"droplet_id":101,"estimated_reclaim_at":"2026-12-21T10:00:00Z"}],"links":{},"meta":{"total":1}}`},
	})
	spot := &mqlDigitaloceanDroplet{MqlRuntime: rt, Id: plugin.TValue[int64]{Data: 101, State: plugin.StateIsSet}}
	got, err := spot.estimatedReclaimAt()
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC), *got)

	regular := &mqlDigitaloceanDroplet{MqlRuntime: rt, Id: plugin.TValue[int64]{Data: 202, State: plugin.StateIsSet}}
	got, err = regular.estimatedReclaimAt()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, regular.EstimatedReclaimAt.IsNull())
}

// Synthetic: a refused report is an error, not "nothing scheduled".
func TestDropletEstimatedReclaimAtRefused(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/reports/droplet_pending_reclaim": {403, `{"id":"forbidden","message":"You are not authorized to perform this operation"}`},
	})
	d := &mqlDigitaloceanDroplet{MqlRuntime: rt, Id: plugin.TValue[int64]{Data: 101, State: plugin.StateIsSet}}
	_, err := d.estimatedReclaimAt()
	assert.Error(t, err)
}
