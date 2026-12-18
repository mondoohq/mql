// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/akeyless/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlAkeyless) items() ([]any, error) {
	list, err := akeylessConn(r.MqlRuntime).Items(context.Background())
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(list))
	for i := range list {
		m, err := newItem(r.MqlRuntime, &list[i])
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

type mqlAkeylessItemInternal struct {
	cacheProtectionKey string
	cacheTargetAssocs  []connection.ItemTargetAssociation
	cacheGatewayIDs    []int64
}

func newItem(runtime *plugin.Runtime, it *connection.Item) (*mqlAkeylessItem, error) {
	var rotator *connection.RotatedSecretDetails
	if it.GeneralInfo != nil {
		rotator = it.GeneralInfo.RotatedSecretDetails
	}
	if rotator == nil {
		rotator = &connection.RotatedSecretDetails{}
	}

	res, err := CreateResource(runtime, "akeyless.item", map[string]*llx.RawData{
		"__id":                 llx.StringData("akeyless.item/" + it.Name),
		"id":                   llx.IntDataPtr(it.ID),
		"displayId":            llx.StringData(it.DisplayID),
		"name":                 llx.StringData(it.Name),
		"type":                 llx.StringData(it.Type),
		"subType":              llx.StringData(it.SubType),
		"description":          llx.StringData(it.Metadata),
		"tags":                 llx.ArrayData(strSlice(it.Tags), types.String),
		"state":                llx.StringData(it.State),
		"enabled":              llx.BoolDataPtr(it.IsEnabled),
		"deleteProtection":     llx.BoolDataPtr(it.DeleteProtection),
		"protectionKeyType":    llx.StringData(it.ProtectionKeyType),
		"withCustomerFragment": llx.BoolDataPtr(it.WithCustomerFragment),
		"accessRequestEnabled": llx.BoolDataPtr(it.IsAccessRequestEnabled),
		"autoRotate":           llx.BoolDataPtr(it.AutoRotate),
		"rotationIntervalDays": llx.IntDataPtr(it.RotationInterval),
		"lastRotatedAt":        llx.TimeDataPtr(nonZeroTime(it.LastRotationDate)),
		"nextRotationAt":       llx.TimeDataPtr(nonZeroTime(it.NextRotationDate)),
		"rotatorType":          llx.StringData(rotator.RotatorType),
		"rotatorStatus":        llx.StringData(rotator.RotatorStatus),
		"lastVersion":          llx.IntDataPtr(it.LastVersion),
		"deletionScheduledAt":  llx.TimeDataPtr(nonZeroTime(it.DeletionDate)),
		"createdAt":            llx.TimeDataPtr(nonZeroTime(it.CreationDate)),
		"updatedAt":            llx.TimeDataPtr(nonZeroTime(it.ModificationDate)),
		"lastAccessedAt":       llx.TimeDataPtr(nonZeroTime(it.AccessDate)),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlAkeylessItem)
	m.cacheProtectionKey = it.ProtectionKeyName
	m.cacheTargetAssocs = it.TargetAssocs
	for _, g := range it.GatewayDetails {
		if g.ClusterID != nil {
			m.cacheGatewayIDs = append(m.cacheGatewayIDs, *g.ClusterID)
		}
	}
	return m, nil
}

func (r *mqlAkeylessItem) protectionKey() (*mqlAkeylessItem, error) {
	item, err := findItem(r.MqlRuntime, nil, r.cacheProtectionKey)
	if err != nil {
		return nil, err
	}
	if item == nil {
		nullResource(&r.ProtectionKey)
	}
	return item, nil
}

func (r *mqlAkeylessItem) targets() ([]any, error) {
	res := []any{}
	for _, a := range r.cacheTargetAssocs {
		t, err := findTarget(r.MqlRuntime, a.TargetName)
		if err != nil {
			return nil, err
		}
		if t != nil {
			res = append(res, t)
		}
	}
	return res, nil
}

func (r *mqlAkeylessItem) gateways() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheGatewayIDs {
		g, err := findGateway(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if g != nil {
			res = append(res, g)
		}
	}
	return res, nil
}

// findItem returns the item with the given ID or, when id is nil, the given
// name. It returns nil when neither is set or the account lists no such item.
func findItem(runtime *plugin.Runtime, id *int64, name string) (*mqlAkeylessItem, error) {
	if id == nil && name == "" {
		return nil, nil
	}
	item, err := akeylessConn(runtime).ItemByRef(context.Background(), id, name)
	if err != nil {
		return nil, connection.Classify(err)
	}
	if item == nil {
		return nil, nil
	}
	return newItem(runtime, item)
}
