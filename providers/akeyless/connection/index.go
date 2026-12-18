// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"strconv"
	"strings"
	"sync"
)

// PathKey is the lookup key of an object name. Object names are paths that
// a reference may write with or without the leading slash.
func PathKey(name string) string {
	return strings.TrimPrefix(name, "/")
}

// index maps a key to an element of a cached list. It is built once per
// connection, so resolving N references costs one list call and N map
// lookups. When two elements share a key, the first one listed wins. A
// failed list call builds nothing: the error goes to the caller, and the
// next lookup asks the list again (which keeps refusals, see cached).
type index[T any] struct {
	mu sync.Mutex
	m  map[string]*T
}

func (x *index[T]) get(list func() ([]T, error), keys func(*T) []string) (map[string]*T, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.m != nil {
		return x.m, nil
	}
	all, err := list()
	if err != nil {
		return nil, err
	}
	m := make(map[string]*T, len(all))
	for i := range all {
		for _, k := range keys(&all[i]) {
			if k == "" {
				continue
			}
			if _, ok := m[k]; !ok {
				m[k] = &all[i]
			}
		}
	}
	x.m = m
	return m, nil
}

func idKey(id *int64) string {
	if id == nil {
		return ""
	}
	return strconv.FormatInt(*id, 10)
}

type indexes struct {
	rolesByName         index[Role]
	authMethodsByAccess index[AuthMethod]
	targetsByName       index[Target]
	gatewaysByID        index[Gateway]
	itemsByID           index[Item]
	itemsByName         index[Item]
}

// RoleByName returns the role with the given name, or nil when the account
// lists none.
func (c *AkeylessConnection) RoleByName(ctx context.Context, name string) (*Role, error) {
	m, err := c.idx.rolesByName.get(func() ([]Role, error) { return c.Roles(ctx) },
		func(r *Role) []string { return []string{PathKey(r.Name)} })
	if err != nil {
		return nil, err
	}
	return m[PathKey(name)], nil
}

// AuthMethodByAccessID returns the auth method with the given access ID, or
// nil when the account lists none.
func (c *AkeylessConnection) AuthMethodByAccessID(ctx context.Context, accessID string) (*AuthMethod, error) {
	m, err := c.idx.authMethodsByAccess.get(func() ([]AuthMethod, error) { return c.AuthMethods(ctx) },
		func(a *AuthMethod) []string { return []string{a.AccessID} })
	if err != nil {
		return nil, err
	}
	return m[accessID], nil
}

// TargetByName returns the target with the given name, or nil when the
// account lists none.
func (c *AkeylessConnection) TargetByName(ctx context.Context, name string) (*Target, error) {
	m, err := c.idx.targetsByName.get(func() ([]Target, error) { return c.Targets(ctx) },
		func(t *Target) []string { return []string{PathKey(t.Name)} })
	if err != nil {
		return nil, err
	}
	return m[PathKey(name)], nil
}

// GatewayByID returns the gateway cluster with the given ID, or nil when the
// account lists none.
func (c *AkeylessConnection) GatewayByID(ctx context.Context, id int64) (*Gateway, error) {
	m, err := c.idx.gatewaysByID.get(func() ([]Gateway, error) { return c.Gateways(ctx) },
		func(g *Gateway) []string { return []string{idKey(g.ID)} })
	if err != nil {
		return nil, err
	}
	return m[idKey(&id)], nil
}

// ItemByRef returns the item with the given ID or, when id is nil, the given
// name. An ID that the account does not list finds nothing, even when the
// name would match. It returns nil when neither is set or nothing matches.
func (c *AkeylessConnection) ItemByRef(ctx context.Context, id *int64, name string) (*Item, error) {
	list := func() ([]Item, error) { return c.Items(ctx) }
	if id != nil {
		m, err := c.idx.itemsByID.get(list, func(it *Item) []string { return []string{idKey(it.ID)} })
		if err != nil {
			return nil, err
		}
		return m[idKey(id)], nil
	}
	m, err := c.idx.itemsByName.get(list, func(it *Item) []string { return []string{PathKey(it.Name)} })
	if err != nil {
		return nil, err
	}
	return m[PathKey(name)], nil
}
