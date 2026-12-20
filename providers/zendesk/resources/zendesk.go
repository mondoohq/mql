// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/zendesk/connection"
)

// mqlZendeskInternal holds the indexes over the root's lists, built once
// from the cached list, and the users and organizations that were fetched in
// batches because they are not in a list the root already holds.
type mqlZendeskInternal struct {
	lock sync.Mutex

	teamMemberIdx      map[int64]*mqlZendeskUser
	groupIdx           map[int64]*mqlZendeskGroup
	customRoleIdx      map[int64]*mqlZendeskCustomRole
	oauthClientIdx     map[int64]*mqlZendeskOauthClient
	webhookIdx         map[string]*mqlZendeskWebhook
	organizationIdx    map[int64]*mqlZendeskOrganization
	membershipsByUser  map[int64][]*mqlZendeskGroupMembership
	membershipsByGroup map[int64][]*mqlZendeskGroupMembership

	// users and orgs hold records fetched through show_many; notFound the
	// ids show_many did not return.
	users    map[int64]*mqlZendeskUser
	orgs     map[int64]*mqlZendeskOrganization
	notFound map[string]bool
}

func zendeskConn(runtime *plugin.Runtime) *connection.ZendeskConnection {
	return runtime.Connection.(*connection.ZendeskConnection)
}

func (r *mqlZendesk) id() (string, error) {
	return "zendesk", nil
}

func (r *mqlZendesk) subdomain() (string, error) {
	return zendeskConn(r.MqlRuntime).Subdomain(), nil
}

// zendeskRoot returns the cached root resource, so list fields fetched once
// serve every lookup.
func zendeskRoot(runtime *plugin.Runtime) (*mqlZendesk, error) {
	res, err := NewResource(runtime, "zendesk", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlZendesk), nil
}

// --- decoding helpers ---------------------------------------------------

// zTime decodes a Zendesk timestamp. Absent, null, empty or unparseable values
// stay nil, so the field reads null instead of year 1.
type zTime struct {
	t *time.Time
}

func (z *zTime) UnmarshalJSON(b []byte) error {
	if bytes.Equal(b, []byte("null")) {
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil || s == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		z.t = &t
	}
	return nil
}

// Time returns the decoded time, or nil when it was absent.
func (z zTime) Time() *time.Time { return z.t }

// zBool decodes a boolean that Zendesk sometimes sends as a string ("true").
// Absent or null stays nil.
type zBool struct {
	v *bool
}

func (z *zBool) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	switch strings.ToLower(s) {
	case "true", "1":
		v := true
		z.v = &v
	case "false", "0":
		v := false
		z.v = &v
	}
	return nil
}

// Ptr returns the decoded value, or nil when it was absent.
func (z zBool) Ptr() *bool { return z.v }

// zStrings decodes a list that Zendesk sends either as a JSON array of strings
// or as a single space-separated string (ip_ranges, scope).
type zStrings []string

func (z *zStrings) UnmarshalJSON(b []byte) error {
	if bytes.Equal(b, []byte("null")) {
		return nil
	}
	var list []string
	if err := json.Unmarshal(b, &list); err == nil {
		*z = list
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*z = strings.Fields(s)
	return nil
}

func strSliceToAny(in []string) []any {
	out := make([]any, len(in))
	for i := range in {
		out[i] = in[i]
	}
	return out
}

func dictSliceToAny(in []map[string]any) []any {
	out := make([]any, len(in))
	for i := range in {
		out[i] = in[i]
	}
	return out
}

func idString(id int64) string {
	return strconv.FormatInt(id, 10)
}

// --- lookups ------------------------------------------------------------

// showManyBatch is the most ids show_many accepts in one call.
const showManyBatch = 100

// buildIndex returns *slot, building it from list under the root's lock the
// first time. list is read before the lock is taken, so no API call runs
// while it is held.
func buildIndex[K comparable, V any](root *mqlZendesk, slot *map[K]V, list *plugin.TValue[[]any], key func(V) K) (map[K]V, error) {
	if list.Error != nil {
		return nil, list.Error
	}
	root.lock.Lock()
	defer root.lock.Unlock()
	if *slot == nil {
		idx := make(map[K]V, len(list.Data))
		for _, item := range list.Data {
			v := item.(V)
			k := key(v)
			if _, ok := idx[k]; !ok {
				idx[k] = v
			}
		}
		*slot = idx
	}
	return *slot, nil
}

func teamMemberIndex(root *mqlZendesk) (map[int64]*mqlZendeskUser, error) {
	return buildIndex(root, &root.teamMemberIdx, root.GetTeamMembers(), func(u *mqlZendeskUser) int64 { return u.Id.Data })
}

// userByID resolves a user. Team members come from the root's list. Anyone
// else (an end user who owns an OAuth token, for example) is fetched through
// show_many together with up to 99 other users the loaded lists reference,
// and cached. A user that no longer exists resolves to nil.
func userByID(runtime *plugin.Runtime, id int64) (*mqlZendeskUser, error) {
	root, err := zendeskRoot(runtime)
	if err != nil {
		return nil, err
	}
	members, err := teamMemberIndex(root)
	if err != nil {
		return nil, err
	}
	if u, ok := members[id]; ok {
		return u, nil
	}

	key := "user/" + idString(id)
	root.lock.Lock()
	u, ok := root.users[id]
	missing := root.notFound[key]
	root.lock.Unlock()
	if ok {
		return u, nil
	}
	if missing {
		return nil, nil
	}

	batch := pendingIDs(root, id, "user/", referencedUserIDs(root, members))
	var resp struct {
		Users []userRecord `json:"users"`
	}
	q := url.Values{"ids": []string{joinIDs(batch)}}
	if err := zendeskConn(runtime).Get(context.Background(), "/api/v2/users/show_many", q, &resp); err != nil {
		return nil, err
	}
	fetched := make(map[int64]*mqlZendeskUser, len(resp.Users))
	for _, rec := range resp.Users {
		u, err := newUser(runtime, rec)
		if err != nil {
			return nil, err
		}
		fetched[rec.ID] = u
	}

	root.lock.Lock()
	defer root.lock.Unlock()
	if root.users == nil {
		root.users = map[int64]*mqlZendeskUser{}
	}
	for _, bid := range batch {
		if u, ok := fetched[bid]; ok {
			root.users[bid] = u
		} else {
			rememberNotFound(root, "user/"+idString(bid))
		}
	}
	return root.users[id], nil
}

// referencedUserIDs lists the user ids the root's already loaded lists point
// at, other than team members. It never triggers a list fetch.
func referencedUserIDs(root *mqlZendesk, members map[int64]*mqlZendeskUser) []int64 {
	out := []int64{}
	add := func(id *int64) {
		if id == nil || *id <= 0 {
			return
		}
		if _, ok := members[*id]; ok {
			return
		}
		out = append(out, *id)
	}
	if loaded(&root.GroupMemberships) {
		for _, m := range root.GroupMemberships.Data {
			id := m.(*mqlZendeskGroupMembership).cacheUserID
			add(&id)
		}
	}
	if loaded(&root.OauthTokens) {
		for _, t := range root.OauthTokens.Data {
			add(t.(*mqlZendeskOauthToken).cacheUserID)
		}
	}
	if loaded(&root.OauthClients) {
		for _, c := range root.OauthClients.Data {
			add(c.(*mqlZendeskOauthClient).cacheUserID)
		}
	}
	if loaded(&root.AuditLog) {
		for _, e := range root.AuditLog.Data {
			add(e.(*mqlZendeskAuditLogEntry).cacheActorID)
		}
	}
	return out
}

// loaded reports whether a root list has been read successfully.
func loaded(list *plugin.TValue[[]any]) bool {
	return list.IsSet() && list.Error == nil
}

// pendingIDs returns want followed by up to showManyBatch-1 other candidates
// that are neither cached nor known to be missing, without duplicates.
func pendingIDs(root *mqlZendesk, want int64, prefix string, candidates []int64) []int64 {
	root.lock.Lock()
	defer root.lock.Unlock()
	batch := []int64{want}
	seen := map[int64]bool{want: true}
	for _, id := range candidates {
		if len(batch) >= showManyBatch {
			break
		}
		if seen[id] || root.notFound[prefix+idString(id)] {
			continue
		}
		seen[id] = true
		if prefix == "user/" {
			if _, ok := root.users[id]; ok {
				continue
			}
		} else if _, ok := root.orgs[id]; ok {
			continue
		}
		batch = append(batch, id)
	}
	return batch
}

func joinIDs(ids []int64) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = idString(id)
	}
	return strings.Join(parts, ",")
}

// organizationByID resolves an organization from the root's list when it has
// been read. Otherwise it fetches the organization through show_many together
// with up to 99 others the users read so far belong to, since an account can
// hold far more organizations than the lookups need.
func organizationByID(runtime *plugin.Runtime, id int64) (*mqlZendeskOrganization, error) {
	root, err := zendeskRoot(runtime)
	if err != nil {
		return nil, err
	}
	if loaded(&root.Organizations) {
		idx, err := buildIndex(root, &root.organizationIdx, &root.Organizations, func(o *mqlZendeskOrganization) int64 { return o.Id.Data })
		if err != nil {
			return nil, err
		}
		return idx[id], nil
	}

	key := "organization/" + idString(id)
	root.lock.Lock()
	o, ok := root.orgs[id]
	missing := root.notFound[key]
	candidates := []int64{}
	for _, u := range root.teamMemberIdx {
		if u.cacheOrganizationID != nil {
			candidates = append(candidates, *u.cacheOrganizationID)
		}
	}
	for _, u := range root.users {
		if u.cacheOrganizationID != nil {
			candidates = append(candidates, *u.cacheOrganizationID)
		}
	}
	root.lock.Unlock()
	if ok {
		return o, nil
	}
	if missing {
		return nil, nil
	}
	// Map iteration order is random; sort so batches are reproducible.
	slices.Sort(candidates)

	batch := pendingIDs(root, id, "organization/", candidates)
	var resp struct {
		Organizations []organizationRecord `json:"organizations"`
	}
	q := url.Values{"ids": []string{joinIDs(batch)}}
	if err := zendeskConn(runtime).Get(context.Background(), "/api/v2/organizations/show_many", q, &resp); err != nil {
		return nil, err
	}
	fetched := make(map[int64]*mqlZendeskOrganization, len(resp.Organizations))
	for _, rec := range resp.Organizations {
		o, err := newOrganization(runtime, rec)
		if err != nil {
			return nil, err
		}
		fetched[rec.ID] = o
	}

	root.lock.Lock()
	defer root.lock.Unlock()
	if root.orgs == nil {
		root.orgs = map[int64]*mqlZendeskOrganization{}
	}
	for _, bid := range batch {
		if o, ok := fetched[bid]; ok {
			root.orgs[bid] = o
		} else {
			rememberNotFound(root, "organization/"+idString(bid))
		}
	}
	return root.orgs[id], nil
}

// rememberNotFound records a missing id. The caller holds root.lock.
func rememberNotFound(root *mqlZendesk, key string) {
	if root.notFound == nil {
		root.notFound = map[string]bool{}
	}
	root.notFound[key] = true
}

// groupByID resolves a group from the root's group list.
func groupByID(runtime *plugin.Runtime, id int64) (*mqlZendeskGroup, error) {
	root, err := zendeskRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := buildIndex(root, &root.groupIdx, root.GetGroups(), func(g *mqlZendeskGroup) int64 { return g.Id.Data })
	if err != nil {
		return nil, err
	}
	return idx[id], nil
}

// customRoleByID resolves a custom role from the root's role list.
func customRoleByID(runtime *plugin.Runtime, id int64) (*mqlZendeskCustomRole, error) {
	root, err := zendeskRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := buildIndex(root, &root.customRoleIdx, root.GetCustomRoles(), func(r *mqlZendeskCustomRole) int64 { return r.Id.Data })
	if err != nil {
		return nil, err
	}
	return idx[id], nil
}

// oauthClientByID resolves an OAuth client from the root's client list.
func oauthClientByID(runtime *plugin.Runtime, id int64) (*mqlZendeskOauthClient, error) {
	root, err := zendeskRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := buildIndex(root, &root.oauthClientIdx, root.GetOauthClients(), func(c *mqlZendeskOauthClient) int64 { return c.Id.Data })
	if err != nil {
		return nil, err
	}
	return idx[id], nil
}

// webhookIndex returns the root's webhooks by id.
func webhookIndex(runtime *plugin.Runtime) (map[string]*mqlZendeskWebhook, error) {
	root, err := zendeskRoot(runtime)
	if err != nil {
		return nil, err
	}
	return buildIndex(root, &root.webhookIdx, root.GetWebhooks(), func(w *mqlZendeskWebhook) string { return w.Id.Data })
}

// membershipIndex returns the root's group memberships grouped by user and by
// group, in list order.
func membershipIndex(runtime *plugin.Runtime) (byUser, byGroup map[int64][]*mqlZendeskGroupMembership, err error) {
	root, err := zendeskRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	list := root.GetGroupMemberships()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	root.lock.Lock()
	defer root.lock.Unlock()
	if root.membershipsByUser == nil {
		root.membershipsByUser = map[int64][]*mqlZendeskGroupMembership{}
		root.membershipsByGroup = map[int64][]*mqlZendeskGroupMembership{}
		for _, item := range list.Data {
			m := item.(*mqlZendeskGroupMembership)
			root.membershipsByUser[m.cacheUserID] = append(root.membershipsByUser[m.cacheUserID], m)
			root.membershipsByGroup[m.cacheGroupID] = append(root.membershipsByGroup[m.cacheGroupID], m)
		}
	}
	return root.membershipsByUser, root.membershipsByGroup, nil
}
