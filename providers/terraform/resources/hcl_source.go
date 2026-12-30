// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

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

// The root module a state or plan was applied from lives on the configuration
// asset, not on the state or plan asset. The field answers with a reference to
// it by the type and id the stored relationship names it with, and the runtime
// reads that relationship to answer the reference's fields on the
// configuration asset. The reference is not created on this asset: nothing
// here can answer for it.

func (t *mqlTerraformState) hclRootModule() (*mqlTerraformRootModule, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	if state, _ := conn.State(); state == nil {
		return nil, errNoState
	}
	if conn.HclSource() == nil {
		t.HclRootModule.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return relatedRootModule(t.MqlRuntime, conn.HclSource().Relationship(connection.StateResourceType, connection.StateResourceID)), nil
}

func (t *mqlTerraformPlan) hclRootModule() (*mqlTerraformRootModule, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	if plan, _ := conn.Plan(); plan == nil || conn.HclSource() == nil {
		t.HclRootModule.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return relatedRootModule(t.MqlRuntime, conn.HclSource().Relationship(connection.PlanResourceType, connection.PlanResourceID)), nil
}

// relatedRootModule is a reference to the root module a relationship points
// at, by the id the relationship stores.
func relatedRootModule(runtime *plugin.Runtime, rel *inventory.AssetRelationship) *mqlTerraformRootModule {
	return &mqlTerraformRootModule{MqlRuntime: runtime, __id: rel.ResourceId}
}

// FindResource finds a root module of a configuration by its id when a query
// reached it through a relationship stored on a state or plan asset, before
// anything on the configuration asset listed the root modules.
func FindResource(runtime *plugin.Runtime, name string, id string) (plugin.Resource, error) {
	if name != connection.RootModuleResourceType {
		return nil, nil
	}
	conn, ok := runtime.Connection.(*connection.Connection)
	if !ok || conn.RootModules() == nil {
		return nil, nil
	}
	o, err := CreateResource(runtime, "terraform", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	tf, ok := o.(*mqlTerraform)
	if !ok {
		return nil, errors.New("cannot find root modules: terraform is not a terraform resource")
	}
	roots := tf.GetRootModules()
	if roots.Error != nil {
		return nil, roots.Error
	}
	for _, root := range roots.Data {
		if rm, ok := root.(*mqlTerraformRootModule); ok && rm.__id == id {
			return rm, nil
		}
	}
	return nil, nil
}
