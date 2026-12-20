// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/duo/connection"
	"go.mondoo.com/mql/types"
)

// Admin API endpoints the provider reads.
const (
	endpointSettings            = "/admin/v1/settings"
	endpointAdminAuthMethods    = "/admin/v1/admins/allowed_auth_methods"
	endpointPolicies            = "/admin/v2/policies"
	endpointGlobalPolicy        = "/admin/v2/policies/global"
	endpointAdmins              = "/admin/v1/admins"
	endpointAdministrativeUnits = "/admin/v1/administrative_units"
	endpointUsers               = "/admin/v1/users"
	endpointGroups              = "/admin/v1/groups"
	endpointPhones              = "/admin/v1/phones"
	endpointTokens              = "/admin/v1/tokens"
	endpointWebauthn            = "/admin/v1/webauthncredentials"
	endpointIntegrations        = "/admin/v3/integrations"
	endpointAuthLogs            = "/admin/v2/logs/authentication"
	endpointAdminLogs           = "/admin/v1/logs/administrator"
)

// pageLimits is the page size the provider asks each list endpoint for: the
// maximum the Admin API documents for it. defaultPageLimit serves the
// endpoints that document 500 (administrators, phones, tokens, WebAuthn
// credentials).
var pageLimits = map[string]int{
	endpointUsers:               300,
	endpointGroups:              100,
	endpointPolicies:            100,
	endpointIntegrations:        300,
	endpointAdministrativeUnits: 100,
}

const defaultPageLimit = 500

func pageLimit(endpoint string) int {
	if n, ok := pageLimits[endpoint]; ok {
		return n
	}
	return defaultPageLimit
}

// initDuo fills the account's static fields from the connection. They are
// plain fields in duo.lr, so the runtime reads them from the creation
// arguments and never calls an accessor.
func initDuo(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	conn := runtime.Connection.(*connection.DuoConnection)
	args["__id"] = llx.StringData(conn.ApiHostname())
	args["apiHostname"] = llx.StringData(conn.ApiHostname())
	return args, nil, nil
}

func (r *mqlDuo) id() (string, error) {
	return r.ApiHostname.Data, nil
}

func duoConn(runtime *plugin.Runtime) *connection.DuoConnection {
	return runtime.Connection.(*connection.DuoConnection)
}

// listAll reads every page of an offset-paged endpoint into a slice of T.
func listAll[T any](conn *connection.DuoConnection, endpoint string, permission string) ([]T, error) {
	out := []T{}
	err := conn.Client().ListOffset(endpoint, nil, pageLimit(endpoint), permission, func(raw json.RawMessage) error {
		var page []T
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		out = append(out, page...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// cachedList reads an offset-paged collection once per connection. The
// collections are what references between resources resolve against, so a
// reference costs a lookup instead of a request.
func cachedList[T any](runtime *plugin.Runtime, endpoint string, permission string) ([]T, error) {
	conn := duoConn(runtime)
	v, err := conn.Cached(endpoint, func() (any, error) {
		return listAll[T](conn, endpoint, permission)
	})
	if err != nil {
		return nil, err
	}
	return v.([]T), nil
}

// getObject reads a single-object endpoint into out.
func getObject(conn *connection.DuoConnection, endpoint string, permission string, out any) error {
	raw, _, err := conn.Client().Get(endpoint, nil, permission)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return llx.MalformedData(fmt.Errorf("cannot decode the answer of the Duo Admin API for %s: %w", endpoint, err))
	}
	return nil
}

func cachedUsers(runtime *plugin.Runtime) ([]apiUser, error) {
	return cachedList[apiUser](runtime, endpointUsers, connection.PermReadResource)
}

func cachedGroups(runtime *plugin.Runtime) ([]apiGroup, error) {
	return cachedList[apiGroup](runtime, endpointGroups, connection.PermReadResource)
}

func cachedPhones(runtime *plugin.Runtime) ([]apiPhone, error) {
	return cachedList[apiPhone](runtime, endpointPhones, connection.PermReadResource)
}

func cachedTokens(runtime *plugin.Runtime) ([]apiToken, error) {
	return cachedList[apiToken](runtime, endpointTokens, connection.PermReadResource)
}

func cachedWebauthn(runtime *plugin.Runtime) ([]apiWebauthn, error) {
	return cachedList[apiWebauthn](runtime, endpointWebauthn, connection.PermReadResource)
}

func cachedAdmins(runtime *plugin.Runtime) ([]apiAdmin, error) {
	return cachedList[apiAdmin](runtime, endpointAdmins, connection.PermAdministrators)
}

func cachedAdminUnits(runtime *plugin.Runtime) ([]apiAdminUnit, error) {
	return cachedList[apiAdminUnit](runtime, endpointAdministrativeUnits, connection.PermAdministrators)
}

func cachedIntegrations(runtime *plugin.Runtime) ([]apiIntegration, error) {
	return cachedList[apiIntegration](runtime, endpointIntegrations, connection.PermApplications)
}

func cachedPolicies(runtime *plugin.Runtime) ([]apiPolicy, error) {
	return cachedList[apiPolicy](runtime, endpointPolicies, connection.PermReadResource)
}

// listIndex looks items of a cached list up by key. It holds positions into
// the list, not copies of the items.
type listIndex[T any] struct {
	items []T
	pos   map[string]int
}

func buildIndex[T any](items []T, key func(T) string) *listIndex[T] {
	pos := make(map[string]int, len(items))
	for i := range items {
		if k := key(items[i]); k != "" {
			if _, dup := pos[k]; !dup {
				pos[k] = i
			}
		}
	}
	return &listIndex[T]{items: items, pos: pos}
}

func (ix *listIndex[T]) get(key string) (T, bool) {
	i, ok := ix.pos[key]
	if !ok {
		var zero T
		return zero, false
	}
	return ix.items[i], true
}

// multiIndex maps a key to the positions of every item of a cached list that
// carries it, in list order.
type multiIndex[T any] struct {
	items []T
	pos   map[string][]int
}

func buildMultiIndex[T any](items []T, keys func(T) []string) *multiIndex[T] {
	pos := map[string][]int{}
	for i := range items {
		for _, k := range keys(items[i]) {
			if k == "" {
				continue
			}
			if p := pos[k]; len(p) > 0 && p[len(p)-1] == i {
				continue
			}
			pos[k] = append(pos[k], i)
		}
	}
	return &multiIndex[T]{items: items, pos: pos}
}

func (ix *multiIndex[T]) get(key string) []T {
	p := ix.pos[key]
	out := make([]T, 0, len(p))
	for _, i := range p {
		out = append(out, ix.items[i])
	}
	return out
}

// cachedIndex builds an index over a cached list once per connection, next
// to the list. name tells several indexes of one list apart.
func cachedIndex[T any](runtime *plugin.Runtime, endpoint, permission, name string, key func(T) string) (*listIndex[T], error) {
	v, err := duoConn(runtime).Cached(endpoint+"#"+name, func() (any, error) {
		items, err := cachedList[T](runtime, endpoint, permission)
		if err != nil {
			return nil, err
		}
		return buildIndex(items, key), nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*listIndex[T]), nil
}

// cachedMultiIndex is cachedIndex for a key several items can share.
func cachedMultiIndex[T any](runtime *plugin.Runtime, endpoint, permission, name string, keys func(T) []string) (*multiIndex[T], error) {
	v, err := duoConn(runtime).Cached(endpoint+"#"+name, func() (any, error) {
		items, err := cachedList[T](runtime, endpoint, permission)
		if err != nil {
			return nil, err
		}
		return buildMultiIndex(items, keys), nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*multiIndex[T]), nil
}

func usersByID(runtime *plugin.Runtime) (*listIndex[apiUser], error) {
	return cachedIndex(runtime, endpointUsers, connection.PermReadResource, "id", func(u apiUser) string { return u.UserID })
}

// usersByGroup maps a group ID to the users that name the group.
func usersByGroup(runtime *plugin.Runtime) (*multiIndex[apiUser], error) {
	return cachedMultiIndex(runtime, endpointUsers, connection.PermReadResource, "group", func(u apiUser) []string {
		return refIDs(u.Groups, func(r apiIDRef) string { return r.GroupID })
	})
}

func groupsByID(runtime *plugin.Runtime) (*listIndex[apiGroup], error) {
	return cachedIndex(runtime, endpointGroups, connection.PermReadResource, "id", func(g apiGroup) string { return g.GroupID })
}

func phonesByID(runtime *plugin.Runtime) (*listIndex[apiPhone], error) {
	return cachedIndex(runtime, endpointPhones, connection.PermReadResource, "id", func(p apiPhone) string { return p.PhoneID })
}

func tokensByID(runtime *plugin.Runtime) (*listIndex[apiToken], error) {
	return cachedIndex(runtime, endpointTokens, connection.PermReadResource, "id", func(t apiToken) string { return t.TokenID })
}

func webauthnByKey(runtime *plugin.Runtime) (*listIndex[apiWebauthn], error) {
	return cachedIndex(runtime, endpointWebauthn, connection.PermReadResource, "key", func(c apiWebauthn) string { return c.Webauthnkey })
}

// webauthnByOwner maps a user ID or an administrator ID to the credentials
// the credential list assigns to them.
func webauthnByOwner(runtime *plugin.Runtime) (*multiIndex[apiWebauthn], error) {
	return cachedMultiIndex(runtime, endpointWebauthn, connection.PermReadResource, "owner", func(c apiWebauthn) []string {
		var keys []string
		if c.User != nil && c.User.UserID != "" {
			keys = append(keys, "user/"+c.User.UserID)
		}
		if c.Admin != nil && c.Admin.AdminID != "" {
			keys = append(keys, "admin/"+c.Admin.AdminID)
		}
		return keys
	})
}

func adminsByID(runtime *plugin.Runtime) (*listIndex[apiAdmin], error) {
	return cachedIndex(runtime, endpointAdmins, connection.PermAdministrators, "id", func(a apiAdmin) string { return a.AdminID })
}

// adminsByName maps an administrator name to the administrators with that
// name. The administrator log names its actor only by name.
func adminsByName(runtime *plugin.Runtime) (*multiIndex[apiAdmin], error) {
	return cachedMultiIndex(runtime, endpointAdmins, connection.PermAdministrators, "name", func(a apiAdmin) []string {
		return []string{a.Name}
	})
}

func adminUnitsByID(runtime *plugin.Runtime) (*listIndex[apiAdminUnit], error) {
	return cachedIndex(runtime, endpointAdministrativeUnits, connection.PermAdministrators, "id", func(u apiAdminUnit) string { return u.AdminUnitID })
}

func integrationsByKey(runtime *plugin.Runtime) (*listIndex[apiIntegration], error) {
	return cachedIndex(runtime, endpointIntegrations, connection.PermApplications, "key", func(in apiIntegration) string { return in.IntegrationKey })
}

func policiesByKey(runtime *plugin.Runtime) (*listIndex[apiPolicy], error) {
	return cachedIndex(runtime, endpointPolicies, connection.PermReadResource, "key", func(p apiPolicy) string { return p.PolicyKey })
}

// resolveAll turns ids into resources through lookup, in the order of ids,
// skipping empty and repeated ids. An id the collection does not hold (an
// object deleted between two reads) is skipped.
func resolveAll[T any](ids []string, lookup func(string) (T, bool), create func(T) (plugin.Resource, error)) ([]any, error) {
	out := []any{}
	seen := map[string]bool{}
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		item, ok := lookup(id)
		if !ok {
			continue
		}
		res, err := create(item)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func strSliceData(in []string) *llx.RawData {
	out := make([]any, 0, len(in))
	for _, v := range in {
		out = append(out, v)
	}
	return llx.ArrayData(out, types.String)
}
