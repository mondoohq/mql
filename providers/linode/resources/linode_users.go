// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// mqlLinodeUserInternal keeps the grants of a restricted user in compact
// form: the global grants and the entity grants that give access. The full
// response, which lists every entity of the account, is not kept.
type mqlLinodeUserInternal struct {
	grantsLock    sync.Mutex
	grantsFetched bool
	cacheGrants   *compactGrants
}

type compactGrants struct {
	global  linodego.GlobalUserGrants
	entries []grantEntry
}

func (r *mqlLinode) users() ([]any, error) {
	users, err := conn(r.MqlRuntime).Client().ListUsers(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeAccount)
	}
	out := make([]any, 0, len(users))
	for i := range users {
		u := users[i]
		lastLogin, lastLoginStatus := llx.NilData, llx.NilData
		if u.LastLogin != nil {
			lastLogin = llx.TimeDataPtr(u.LastLogin.LoginDatetime)
			lastLoginStatus = optString(u.LastLogin.Status)
		}
		res, err := CreateResource(r.MqlRuntime, "linode.user", map[string]*llx.RawData{
			"__id":                   llx.StringData("linode.user/" + u.Username),
			"username":               llx.StringData(u.Username),
			"email":                  llx.StringData(u.Email),
			"restricted":             llx.BoolData(u.Restricted),
			"twoFactorEnabled":       llx.BoolData(u.TFAEnabled),
			"userType":               optString(string(u.UserType)),
			"sshKeys":                strArrayData(u.SSHKeys),
			"lastLoginAt":            lastLogin,
			"lastLoginStatus":        lastLoginStatus,
			"passwordCreatedAt":      llx.TimeDataPtr(u.PasswordCreated),
			"hasVerifiedPhoneNumber": llx.BoolData(u.VerifiedPhoneNumber != nil && *u.VerifiedPhoneNumber != ""),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlLinodeUser) id() (string, error) {
	return "linode.user/" + r.Username.Data, nil
}

// fetchGrants reads the grants of a restricted user once and shares them
// between globalGrants and grants. An unrestricted user has every
// permission and no grants, so no call is made for one.
//
// A failed read is not remembered: the next field asks again, so a rate
// limit or an outage does not stick to the user for the whole scan.
func (r *mqlLinodeUser) fetchGrants() (*compactGrants, error) {
	r.grantsLock.Lock()
	defer r.grantsLock.Unlock()
	if r.grantsFetched {
		return r.cacheGrants, nil
	}
	if !r.Restricted.Data {
		r.grantsFetched = true
		return nil, nil
	}
	g, err := conn(r.MqlRuntime).Client().GetUserGrants(ctx(), r.Username.Data)
	if err != nil {
		return nil, classifyError(err, scopeAccount)
	}
	r.grantsFetched = true
	r.cacheGrants = &compactGrants{global: g.Global, entries: entityGrants(g)}
	return r.cacheGrants, nil
}

func (r *mqlLinodeUser) globalGrants() (any, error) {
	g, err := r.fetchGrants()
	if err != nil {
		return nil, err
	}
	if g == nil {
		r.GlobalGrants.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return globalGrantsDict(g.global)
}

// globalGrantsDict renders the global grants with the API's own key names,
// so the dict reads like the API documentation (`account_access`,
// `add_linodes`, ...).
func globalGrantsDict(g linodego.GlobalUserGrants) (map[string]any, error) {
	raw, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// grantEntry is one per-entity grant, flattened out of the per-type lists of
// the API response.
type grantEntry struct {
	entityType string
	entity     linodego.GrantedEntity
}

// entityGrants flattens the per-type grant lists in a fixed type order, so
// the result is stable across scans.
func entityGrants(g *linodego.UserGrants) []grantEntry {
	if g == nil {
		return nil
	}
	byType := []struct {
		name string
		list []linodego.GrantedEntity
	}{
		{"database", g.Database},
		{"domain", g.Domain},
		{"firewall", g.Firewall},
		{"image", g.Image},
		{"linode", g.Linode},
		{"longview", g.Longview},
		{"nodebalancer", g.NodeBalancer},
		{"placement_group", g.PlacementGroup},
		{"stackscript", g.StackScript},
		{"volume", g.Volume},
		{"vpc", g.VPC},
	}
	var out []grantEntry
	for _, t := range byType {
		for _, e := range t.list {
			// The API lists every entity of the account for a restricted
			// user, with null permissions where the grant gives no
			// access. Only grants that give access are kept.
			if e.Permissions == "" {
				continue
			}
			out = append(out, grantEntry{entityType: t.name, entity: e})
		}
	}
	return out
}

func (r *mqlLinodeUser) grants() ([]any, error) {
	g, err := r.fetchGrants()
	if err != nil {
		return nil, err
	}
	var entries []grantEntry
	if g != nil {
		entries = g.entries
	}
	out := make([]any, 0, len(entries))
	for _, e := range entries {
		res, err := CreateResource(r.MqlRuntime, "linode.user.grant", map[string]*llx.RawData{
			"__id":        llx.StringData(fmt.Sprintf("linode.user/%s/grant/%s/%d", r.Username.Data, e.entityType, e.entity.ID)),
			"entityType":  llx.StringData(e.entityType),
			"entityId":    llx.IntData(e.entity.ID),
			"label":       llx.StringData(e.entity.Label),
			"permissions": llx.StringData(string(e.entity.Permissions)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// grantTarget finds the entity a grant points at through the id index of
// one of the root lists. It returns nil when the grant is for another entity
// type or the entity is not in the list.
func grantTarget[T any](r *mqlLinodeUserGrant, entityType string, index func(*mqlLinode) (map[int64]T, error)) (T, bool, error) {
	var zero T
	if r.EntityType.Data != entityType {
		return zero, false, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return zero, false, err
	}
	idx, err := index(rt)
	if err != nil {
		return zero, false, err
	}
	v, ok := idx[r.EntityId.Data]
	return v, ok, nil
}

func (r *mqlLinodeUserGrant) instance() (*mqlLinodeInstance, error) {
	res, ok, err := grantTarget(r, "linode", (*mqlLinode).instanceIndex)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Instance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

func (r *mqlLinodeUserGrant) firewall() (*mqlLinodeFirewall, error) {
	res, ok, err := grantTarget(r, "firewall", (*mqlLinode).firewallIndex)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Firewall.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

func (r *mqlLinodeUserGrant) nodeBalancer() (*mqlLinodeNodeBalancer, error) {
	res, ok, err := grantTarget(r, "nodebalancer", (*mqlLinode).nodeBalancerIndex)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.NodeBalancer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

func (r *mqlLinodeUserGrant) volume() (*mqlLinodeVolume, error) {
	res, ok, err := grantTarget(r, "volume", (*mqlLinode).volumeIndex)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Volume.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

func (r *mqlLinodeUserGrant) domain() (*mqlLinodeDomain, error) {
	res, ok, err := grantTarget(r, "domain", (*mqlLinode).domainIndex)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Domain.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

func (r *mqlLinodeUserGrant) database() (*mqlLinodeDatabase, error) {
	res, ok, err := grantTarget(r, "database", (*mqlLinode).databaseIndex)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Database.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

func (r *mqlLinodeUserGrant) vpc() (*mqlLinodeVpc, error) {
	res, ok, err := grantTarget(r, "vpc", (*mqlLinode).vpcIndex)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

// tokenScopes splits the scope string of a token. Linode separates scopes
// with spaces; commas are accepted as well.
func tokenScopes(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t' || r == '\n'
	})
}

func (r *mqlLinode) tokens() ([]any, error) {
	tokens, err := conn(r.MqlRuntime).Client().ListTokens(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeAccount)
	}
	out := make([]any, 0, len(tokens))
	for i := range tokens {
		t := tokens[i]
		// t.Token holds the leading characters of the token value. It is
		// never read.
		scopes := tokenScopes(t.Scopes)
		res, err := CreateResource(r.MqlRuntime, "linode.token", map[string]*llx.RawData{
			"__id":          llx.StringData(fmt.Sprintf("linode.token/%d", t.ID)),
			"id":            llx.IntData(t.ID),
			"label":         llx.StringData(t.Label),
			"scopes":        strArrayData(scopes),
			"createdAt":     llx.TimeDataPtr(t.Created),
			"expiresAt":     llx.TimeDataPtr(t.Expiry),
			"hasFullAccess": llx.BoolData(slices.Contains(scopes, "*")),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlLinodeToken) id() (string, error) {
	return fmt.Sprintf("linode.token/%d", r.Id.Data), nil
}
