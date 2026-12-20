// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"go.mondoo.com/mql/llx"
)

var errConnectNotConfigured = &ErrNotConfigured{
	What:  "vaults and items",
	Flags: "a 1Password Connect server (--connect-host and --connect-token)",
}

// Vault is a vault as the Connect server returns it, GET /v1/vaults.
// https://www.1password.dev/connect/api-reference
type Vault struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	Description      string     `json:"description"`
	AttributeVersion int64      `json:"attributeVersion"`
	ContentVersion   int64      `json:"contentVersion"`
	Items            int64      `json:"items"`
	Type             string     `json:"type"`
	CreatedAt        *time.Time `json:"createdAt"`
	UpdatedAt        *time.Time `json:"updatedAt"`
}

// ItemURL is one website of an item.
type ItemURL struct {
	Label   string `json:"label"`
	Primary bool   `json:"primary"`
	Href    string `json:"href"`
}

// Item is the item overview of GET /v1/vaults/{id}/items. The overview has no
// fields, sections or files; this provider never requests the full item.
type Item struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Vault struct {
		ID string `json:"id"`
	} `json:"vault"`
	Category     string     `json:"category"`
	URLs         []ItemURL  `json:"urls"`
	Favorite     bool       `json:"favorite"`
	Tags         []string   `json:"tags"`
	Version      int64      `json:"version"`
	State        string     `json:"state"`
	CreatedAt    *time.Time `json:"createdAt"`
	UpdatedAt    *time.Time `json:"updatedAt"`
	LastEditedBy string     `json:"lastEditedBy"`
}

// vaultSet is the vault list with an index by vault ID.
type vaultSet struct {
	list []Vault
	byID map[string]int
}

// ListVaults returns the vaults the Connect token can read. Connect returns
// the full list in one response; it has no pagination.
func (c *OnepasswordConnection) ListVaults(ctx context.Context) ([]Vault, error) {
	vs, err := c.vaultSet(ctx)
	return vs.list, err
}

func (c *OnepasswordConnection) vaultSet(ctx context.Context) (vaultSet, error) {
	if c.connect == nil {
		return vaultSet{}, errConnectNotConfigured
	}
	return c.vaults.get(func() (vaultSet, error) {
		var vaults []Vault
		if err := c.connect.Get(ctx, "/v1/vaults", nil, &vaults); err != nil {
			return vaultSet{}, Classify(err, "")
		}
		vs := vaultSet{list: vaults, byID: make(map[string]int, len(vaults))}
		for i := range vaults {
			vs.byID[vaults[i].ID] = i
		}
		return vs, nil
	})
}

// VaultByID returns the readable vault with the given ID, or nil.
func (c *OnepasswordConnection) VaultByID(ctx context.Context, id string) (*Vault, error) {
	vs, err := c.vaultSet(ctx)
	if err != nil {
		return nil, err
	}
	i, ok := vs.byID[id]
	if !ok {
		return nil, nil
	}
	return &vs.list[i], nil
}

// ListItems returns the item overviews of one vault, cached per vault.
func (c *OnepasswordConnection) ListItems(ctx context.Context, vaultID string) ([]Item, error) {
	if c.connect == nil {
		return nil, errConnectNotConfigured
	}
	c.itemsMu.Lock()
	defer c.itemsMu.Unlock()
	if items, ok := c.items[vaultID]; ok {
		return items, nil
	}
	var items []Item
	if err := c.connect.Get(ctx, "/v1/vaults/"+url.PathEscape(vaultID)+"/items", nil, &items); err != nil {
		// The vault was deleted or the token lost access to it after the
		// vault list was read.
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return nil, llx.NotFound(err)
		}
		return nil, Classify(err, "")
	}
	c.items[vaultID] = items
	return items, nil
}

// FindItem looks an item up by ID across every readable vault. The first
// lookup reads each vault's item list (once per scan) and indexes the items
// by ID; later lookups are map reads.
func (c *OnepasswordConnection) FindItem(ctx context.Context, itemID string) (*Item, error) {
	if c.connect == nil {
		return nil, errConnectNotConfigured
	}
	index, err := c.itemIndex.get(func() (map[string]*Item, error) {
		vaults, err := c.ListVaults(ctx)
		if err != nil {
			return nil, err
		}
		index := map[string]*Item{}
		for _, v := range vaults {
			items, err := c.ListItems(ctx, v.ID)
			if err != nil {
				// A vault deleted since the vault list was read holds nothing.
				if errors.Is(err, llx.ErrNotFound) {
					continue
				}
				return nil, err
			}
			for i := range items {
				if _, ok := index[items[i].ID]; !ok {
					index[items[i].ID] = &items[i]
				}
			}
		}
		return index, nil
	})
	if err != nil {
		return nil, err
	}
	return index[itemID], nil
}

// HasConnect reports whether a Connect server is configured.
func (c *OnepasswordConnection) HasConnect() bool { return c.connect != nil }
