// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/onepassword/connection"
)

func newMqlOnepasswordVault(runtime *plugin.Runtime, v connection.Vault) (*mqlOnepasswordVault, error) {
	res, err := CreateResource(runtime, "onepassword.vault", map[string]*llx.RawData{
		"__id":             llx.StringData(v.ID),
		"id":               llx.StringData(v.ID),
		"name":             llx.StringData(v.Name),
		"description":      llx.StringData(v.Description),
		"type":             llx.StringData(v.Type),
		"itemCount":        llx.IntData(v.Items),
		"attributeVersion": llx.IntData(v.AttributeVersion),
		"contentVersion":   llx.IntData(v.ContentVersion),
		"createdAt":        llx.TimeDataPtr(v.CreatedAt),
		"updatedAt":        llx.TimeDataPtr(v.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOnepasswordVault), nil
}

// findVault returns the vault with the given ID from the cached vault list,
// or nil.
func findVault(runtime *plugin.Runtime, id string) (*mqlOnepasswordVault, error) {
	if id == "" || !getConn(runtime).HasConnect() {
		return nil, nil
	}
	v, err := getConn(runtime).VaultByID(context.Background(), id)
	if err != nil || v == nil {
		return nil, err
	}
	return newMqlOnepasswordVault(runtime, *v)
}

func initOnepasswordVault(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id := stringArg(args, "id")
	if id == "" {
		return nil, nil, fmt.Errorf("onepassword.vault requires an id")
	}
	v, err := findVault(runtime, id)
	if err != nil {
		return nil, nil, err
	}
	if v == nil {
		return nil, nil, fmt.Errorf("onepassword.vault with id %q not found", id)
	}
	return args, v, nil
}

// items lists the item metadata of the vault.
func (v *mqlOnepasswordVault) items() ([]any, error) {
	items, err := getConn(v.MqlRuntime).ListItems(context.Background(), v.Id.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(items))
	for _, it := range items {
		mi, err := newMqlOnepasswordItem(v.MqlRuntime, it)
		if err != nil {
			return nil, err
		}
		res = append(res, mi)
	}
	return res, nil
}
