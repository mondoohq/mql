// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/terraform/connection"
)

// The state and the plan resource stand for the configuration they were
// applied from (plugin.AssetSource). Their own type and id are the anchor,
// the same pair the provider stores as the source of the relationship on the
// asset, so the field and the stored relationship name one link.

var (
	_ plugin.AssetSource = (*mqlTerraformState)(nil)
	_ plugin.AssetSource = (*mqlTerraformPlan)(nil)
)

func (t *mqlTerraformState) hclSource() (*llx.AssetValue, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	if state, _ := conn.State(); state == nil {
		return nil, errNoState
	}
	if conn.HclSource() == nil {
		t.HclSource.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return &llx.AssetValue{ResourceType: connection.StateResourceType, ResourceId: connection.StateResourceID}, nil
}

// MqlAsset is the configuration's asset with the connection that scans it.
// Only a local directory has one; for a git URL or an MRN it is nil.
func (t *mqlTerraformState) MqlAsset() (*inventory.Asset, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	return conn.HclSource().Asset(conn.Dialect()), nil
}

func (t *mqlTerraformPlan) hclSource() (*llx.AssetValue, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	if plan, _ := conn.Plan(); plan == nil || conn.HclSource() == nil {
		t.HclSource.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return &llx.AssetValue{ResourceType: connection.PlanResourceType, ResourceId: connection.PlanResourceID}, nil
}

// MqlAsset is the configuration's asset with the connection that scans it.
// Only a local directory has one; for a git URL or an MRN it is nil.
func (t *mqlTerraformPlan) MqlAsset() (*inventory.Asset, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	return conn.HclSource().Asset(conn.Dialect()), nil
}
