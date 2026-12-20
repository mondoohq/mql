// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/akeyless/connection"
)

func (r *mqlAkeyless) targets() ([]any, error) {
	list, err := akeylessConn(r.MqlRuntime).Targets(context.Background())
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(list))
	for i := range list {
		m, err := newTarget(r.MqlRuntime, &list[i])
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

type mqlAkeylessTargetInternal struct {
	cacheProtectionKey string
	cacheParent        string
	cacheItemAssocs    []connection.TargetItemAssociation
}

func newTarget(runtime *plugin.Runtime, t *connection.Target) (*mqlAkeylessTarget, error) {
	res, err := CreateResource(runtime, "akeyless.target", map[string]*llx.RawData{
		"__id":                 llx.StringData("akeyless.target/" + t.Name),
		"id":                   llx.IntDataPtr(t.ID),
		"name":                 llx.StringData(t.Name),
		"type":                 llx.StringData(t.Type),
		"subType":              llx.StringData(t.SubType),
		"description":          llx.StringData(t.Comment),
		"deleteProtection":     llx.BoolDataPtr(t.DeleteProtection),
		"accessRequestEnabled": llx.BoolDataPtr(t.IsAccessRequestEnabled),
		"withCustomerFragment": llx.BoolDataPtr(t.WithCustomerFragment),
		"lastVersion":          llx.IntDataPtr(t.LastVersion),
		"createdAt":            llx.TimeDataPtr(nonZeroTime(t.CreationDate)),
		"updatedAt":            llx.TimeDataPtr(nonZeroTime(t.ModificationDate)),
		"lastAccessedAt":       llx.TimeDataPtr(nonZeroTime(t.AccessDate)),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlAkeylessTarget)
	m.cacheProtectionKey = t.ProtectionKeyName
	m.cacheParent = t.ParentTargetName
	m.cacheItemAssocs = t.ItemAssocs
	return m, nil
}

func (r *mqlAkeylessTarget) protectionKey() (*mqlAkeylessItem, error) {
	item, err := findItem(r.MqlRuntime, nil, r.cacheProtectionKey)
	if err != nil {
		return nil, err
	}
	if item == nil {
		nullResource(&r.ProtectionKey)
	}
	return item, nil
}

func (r *mqlAkeylessTarget) parentTarget() (*mqlAkeylessTarget, error) {
	t, err := findTarget(r.MqlRuntime, r.cacheParent)
	if err != nil {
		return nil, err
	}
	if t == nil {
		nullResource(&r.ParentTarget)
	}
	return t, nil
}

func (r *mqlAkeylessTarget) items() ([]any, error) {
	res := []any{}
	for _, a := range r.cacheItemAssocs {
		item, err := findItem(r.MqlRuntime, a.ItemID, a.ItemName)
		if err != nil {
			return nil, err
		}
		if item != nil {
			res = append(res, item)
		}
	}
	return res, nil
}

// findTarget returns the target with the given name, or nil when the account
// lists none.
func findTarget(runtime *plugin.Runtime, name string) (*mqlAkeylessTarget, error) {
	if name == "" {
		return nil, nil
	}
	t, err := akeylessConn(runtime).TargetByName(context.Background(), name)
	if err != nil {
		return nil, connection.Classify(err)
	}
	if t == nil {
		return nil, nil
	}
	return newTarget(runtime, t)
}
