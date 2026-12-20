// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/codesphere/connection"
)

type mqlCodesphereVaultInternal struct {
	resourceGroupID int64
}

// vaults lists the shared vaults of the resource group. The API returns vault
// names only.
func (r *mqlCodesphereResourceGroup) vaults() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.CodesphereConnection)
	names, resp, err := conn.API().VaultAPI.VaultListSharedVaults(conn.Context(), int(r.Id.Data)).Execute()
	if err != nil {
		return nil, connection.Classify(resp, err)
	}
	res := make([]any, 0, len(names))
	for _, name := range names {
		o, err := CreateResource(r.MqlRuntime, "codesphere.vault", map[string]*llx.RawData{
			"__id": llx.StringData(vaultID(r.Id.Data, name)),
			"name": llx.StringData(name),
		})
		if err != nil {
			return nil, err
		}
		v := o.(*mqlCodesphereVault)
		v.resourceGroupID = r.Id.Data
		res = append(res, v)
	}
	return res, nil
}

// vaultID keys a vault by its resource group, since vault names are unique
// only within one.
func vaultID(resourceGroupID int64, name string) string {
	return fmt.Sprintf("%d/%s", resourceGroupID, name)
}

// secretNames reads the keys endpoint, which returns names only, never the
// secret values.
func (r *mqlCodesphereVault) secretNames() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.CodesphereConnection)
	keys, resp, err := conn.API().VaultAPI.VaultListSharedSecretKeys(conn.Context(), int(r.resourceGroupID), r.Name.Data).Execute()
	if err != nil {
		return nil, connection.Classify(resp, err)
	}
	return llx.TArr2Raw(keys), nil
}

func (r *mqlCodesphereVault) resourceGroup() (*mqlCodesphereResourceGroup, error) {
	res, err := NewResource(r.MqlRuntime, "codesphere.resourceGroup", map[string]*llx.RawData{
		"id": llx.IntData(r.resourceGroupID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlCodesphereResourceGroup), nil
}
