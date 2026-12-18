// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/onepassword/connection"
	"go.mondoo.com/mql/types"
)

type mqlOnepasswordItemInternal struct {
	cacheVaultID      string
	cacheLastEditedBy string
}

// ItemState returns the item state, ACTIVE when Connect omits it.
func ItemState(state string) string {
	if state == "" {
		return "ACTIVE"
	}
	return state
}

// itemURLs returns the website addresses of an item.
func itemURLs(urls []connection.ItemURL) []any {
	res := make([]any, 0, len(urls))
	for _, u := range urls {
		if u.Href != "" {
			res = append(res, u.Href)
		}
	}
	return res
}

func newMqlOnepasswordItem(runtime *plugin.Runtime, it connection.Item) (*mqlOnepasswordItem, error) {
	res, err := CreateResource(runtime, "onepassword.item", map[string]*llx.RawData{
		"__id":      llx.StringData(it.ID),
		"id":        llx.StringData(it.ID),
		"title":     llx.StringData(it.Title),
		"category":  llx.StringData(it.Category),
		"tags":      llx.ArrayData(llx.TArr2Raw(it.Tags), types.String),
		"urls":      llx.ArrayData(itemURLs(it.URLs), types.String),
		"favorite":  llx.BoolData(it.Favorite),
		"version":   llx.IntData(it.Version),
		"state":     llx.StringData(ItemState(it.State)),
		"createdAt": llx.TimeDataPtr(it.CreatedAt),
		"updatedAt": llx.TimeDataPtr(it.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	mi := res.(*mqlOnepasswordItem)
	mi.cacheVaultID = it.Vault.ID
	mi.cacheLastEditedBy = it.LastEditedBy
	return mi, nil
}

// findItem returns the item with the given ID from the cached item lists, or
// nil.
func findItem(runtime *plugin.Runtime, id string) (*mqlOnepasswordItem, error) {
	if id == "" || !getConn(runtime).HasConnect() {
		return nil, nil
	}
	it, err := getConn(runtime).FindItem(context.Background(), id)
	if err != nil || it == nil {
		return nil, err
	}
	return newMqlOnepasswordItem(runtime, *it)
}

func initOnepasswordItem(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id := stringArg(args, "id")
	if id == "" {
		return nil, nil, fmt.Errorf("onepassword.item requires an id")
	}
	it, err := findItem(runtime, id)
	if err != nil {
		return nil, nil, err
	}
	if it == nil {
		return nil, nil, fmt.Errorf("onepassword.item with id %q not found", id)
	}
	return args, it, nil
}

func (i *mqlOnepasswordItem) vault() (*mqlOnepasswordVault, error) {
	v, err := findVault(i.MqlRuntime, i.cacheVaultID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		i.Vault.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

// usageEvents returns the item's usage events in the events window.
func (i *mqlOnepasswordItem) usageEvents() ([]any, error) {
	events, err := getConn(i.MqlRuntime).AuditEvents(context.Background())
	if err != nil {
		return nil, err
	}
	return newMqlOnepasswordAuditEvents(i.MqlRuntime, events.UsageOf(i.Id.Data))
}

func (i *mqlOnepasswordItem) lastEditedBy() (*mqlOnepasswordUser, error) {
	u, err := findUser(i.MqlRuntime, i.cacheLastEditedBy, "")
	if err != nil {
		return nil, err
	}
	if u == nil {
		i.LastEditedBy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}
