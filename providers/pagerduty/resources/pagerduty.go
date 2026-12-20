// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
)

// ref is a reference to another PagerDuty object, as the API embeds it in a
// parent record: {"id": "PXPGF42", "type": "user_reference", "summary": "..."}.
type ref struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Summary string `json:"summary"`
}

func refIDs(refs []ref) []string {
	ids := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.ID != "" {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

func refID(r *ref) string {
	if r == nil {
		return ""
	}
	return r.ID
}

// parseTime reads an API timestamp. An absent or unparsable value is null, not
// the zero time.
func parseTime(s *string) *time.Time {
	if s == nil || *s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, *s)
	if err != nil {
		return nil
	}
	return &t
}

// urlSchemeHost reduces a URL to its scheme and host name. The path, query and
// user info can carry credentials, so nothing else of the URL is kept.
func urlSchemeHost(raw *string) (scheme *string, host *string) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return nil, nil
	}
	u, err := url.Parse(strings.TrimSpace(*raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, nil
	}
	s := strings.ToLower(u.Scheme)
	h := strings.ToLower(u.Hostname())
	return &s, &h
}

func conn(runtime *plugin.Runtime) *connection.PagerdutyConnection {
	return runtime.Connection.(*connection.PagerdutyConnection)
}

func client(runtime *plugin.Runtime) *connection.Client {
	return conn(runtime).Client()
}

// lazyIndex is one index built once from an account-wide list. Each index has
// its own lock, so a slow paginated walk of one collection does not block a
// lookup in another. A failed build is not stored: the next caller retries.
type lazyIndex[T any] struct {
	mu  sync.Mutex
	idx T
	ok  bool
}

func (l *lazyIndex[T]) get(build func() (T, error)) (T, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ok {
		return l.idx, nil
	}
	idx, err := build()
	if err != nil {
		var zero T
		return zero, err
	}
	l.idx, l.ok = idx, true
	return l.idx, nil
}

// mqlPagerdutyInternal caches an index of each collection by ID, so a typed
// reference resolves against the list the account already returned instead of
// issuing one request per reference. The reverse indexes answer the edges the
// API only records on the other side (which schedules a user is on, which
// services a team owns) from the same lists.
type mqlPagerdutyInternal struct {
	idxUsers     lazyIndex[map[string]*mqlPagerdutyUser]
	idxTeams     lazyIndex[map[string]*mqlPagerdutyTeam]
	idxServices  lazyIndex[map[string]*mqlPagerdutyService]
	idxPolicies  lazyIndex[map[string]*mqlPagerdutyEscalationPolicy]
	idxSchedules lazyIndex[map[string]*mqlPagerdutySchedule]

	revUserSchedules lazyIndex[map[string][]any]
	revUserPolicies  lazyIndex[map[string][]any]
	revTeamServices  lazyIndex[map[string][]any]
	revTeamPolicies  lazyIndex[map[string][]any]
	revTeamSchedules lazyIndex[map[string][]any]
}

func (r *mqlPagerduty) id() (string, error) {
	return "pagerduty", nil
}

// root returns the account resource of the runtime.
func root(runtime *plugin.Runtime) (*mqlPagerduty, error) {
	res, err := CreateResource(runtime, "pagerduty", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlPagerduty), nil
}

func indexByID[T any](items []any, idOf func(T) string) map[string]T {
	idx := make(map[string]T, len(items))
	for _, item := range items {
		if v, ok := item.(T); ok {
			idx[idOf(v)] = v
		}
	}
	return idx
}

// reverseIndex maps each id that keysOf returns for an item to the items that
// name it, in list order. An item that names the same id twice is listed once.
func reverseIndex[T any](items []any, keysOf func(T) []string) map[string][]any {
	idx := map[string][]any{}
	for _, item := range items {
		v, ok := item.(T)
		if !ok {
			continue
		}
		seen := map[string]bool{}
		for _, k := range keysOf(v) {
			if k == "" || seen[k] {
				continue
			}
			seen[k] = true
			idx[k] = append(idx[k], item)
		}
	}
	return idx
}

// pick resolves ids against an index, keeping their order and skipping any the
// account did not return (a deleted object or one the key cannot read).
func pick[T any](idx map[string]T, ids []string) []any {
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		if v, ok := idx[id]; ok {
			res = append(res, v)
		}
	}
	return res
}

func listIndex[T any](l *plugin.TValue[[]any], idOf func(T) string) (map[string]T, error) {
	if l.Error != nil {
		return nil, l.Error
	}
	return indexByID(l.Data, idOf), nil
}

func (r *mqlPagerduty) userIndex() (map[string]*mqlPagerdutyUser, error) {
	return r.idxUsers.get(func() (map[string]*mqlPagerdutyUser, error) {
		return listIndex(r.GetUsers(), func(v *mqlPagerdutyUser) string { return v.Id.Data })
	})
}

func (r *mqlPagerduty) teamIndex() (map[string]*mqlPagerdutyTeam, error) {
	return r.idxTeams.get(func() (map[string]*mqlPagerdutyTeam, error) {
		return listIndex(r.GetTeams(), func(v *mqlPagerdutyTeam) string { return v.Id.Data })
	})
}

func (r *mqlPagerduty) serviceIndex() (map[string]*mqlPagerdutyService, error) {
	return r.idxServices.get(func() (map[string]*mqlPagerdutyService, error) {
		return listIndex(r.GetServices(), func(v *mqlPagerdutyService) string { return v.Id.Data })
	})
}

func (r *mqlPagerduty) policyIndex() (map[string]*mqlPagerdutyEscalationPolicy, error) {
	return r.idxPolicies.get(func() (map[string]*mqlPagerdutyEscalationPolicy, error) {
		return listIndex(r.GetEscalationPolicies(), func(v *mqlPagerdutyEscalationPolicy) string { return v.Id.Data })
	})
}

func (r *mqlPagerduty) scheduleIndex() (map[string]*mqlPagerdutySchedule, error) {
	return r.idxSchedules.get(func() (map[string]*mqlPagerdutySchedule, error) {
		return listIndex(r.GetSchedules(), func(v *mqlPagerdutySchedule) string { return v.Id.Data })
	})
}

func reverseList[T any](l *plugin.TValue[[]any], keysOf func(T) []string) (map[string][]any, error) {
	if l.Error != nil {
		return nil, l.Error
	}
	return reverseIndex(l.Data, keysOf), nil
}

// reverse looks up id in one reverse index of the account resource.
func reverse(runtime *plugin.Runtime, id string, idx func(*mqlPagerduty) (map[string][]any, error)) ([]any, error) {
	r, err := root(runtime)
	if err != nil {
		return nil, err
	}
	m, err := idx(r)
	if err != nil {
		return nil, err
	}
	if list, ok := m[id]; ok {
		return list, nil
	}
	return []any{}, nil
}

func (r *mqlPagerduty) schedulesByUser() (map[string][]any, error) {
	return r.revUserSchedules.get(func() (map[string][]any, error) {
		return reverseList(r.GetSchedules(), func(v *mqlPagerdutySchedule) []string { return v.userIDs })
	})
}

func (r *mqlPagerduty) policiesByUser() (map[string][]any, error) {
	return r.revUserPolicies.get(func() (map[string][]any, error) {
		return reverseList(r.GetEscalationPolicies(), func(v *mqlPagerdutyEscalationPolicy) []string {
			var ids []string
			for _, rule := range v.ruleRecords {
				users, _ := splitTargets(rule.Targets)
				ids = append(ids, users...)
			}
			return ids
		})
	})
}

func (r *mqlPagerduty) servicesByTeam() (map[string][]any, error) {
	return r.revTeamServices.get(func() (map[string][]any, error) {
		return reverseList(r.GetServices(), func(v *mqlPagerdutyService) []string { return v.teamIDs })
	})
}

func (r *mqlPagerduty) policiesByTeam() (map[string][]any, error) {
	return r.revTeamPolicies.get(func() (map[string][]any, error) {
		return reverseList(r.GetEscalationPolicies(), func(v *mqlPagerdutyEscalationPolicy) []string { return v.teamIDs })
	})
}

func (r *mqlPagerduty) schedulesByTeam() (map[string][]any, error) {
	return r.revTeamSchedules.get(func() (map[string][]any, error) {
		return reverseList(r.GetSchedules(), func(v *mqlPagerdutySchedule) []string { return v.teamIDs })
	})
}

// initByID resolves a resource selected by `id` through the cached account
// list, so a lookup costs no request beyond the list walk. A miss is an error,
// never a blank resource.
func initByID[T plugin.Resource](runtime *plugin.Runtime, args map[string]*llx.RawData, kind string,
	index func(*mqlPagerduty) (map[string]T, error),
) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	raw, ok := args["id"]
	if !ok || raw == nil {
		return nil, nil, fmt.Errorf("%s requires an id", kind)
	}
	id, ok := raw.Value.(string)
	if !ok || id == "" {
		return nil, nil, fmt.Errorf("%s requires an id", kind)
	}
	r, err := root(runtime)
	if err != nil {
		return nil, nil, err
	}
	idx, err := index(r)
	if err != nil {
		return nil, nil, err
	}
	if v, ok := idx[id]; ok {
		return nil, v, nil
	}
	return nil, nil, fmt.Errorf("%s with id %q not found", kind, id)
}

func initPagerdutyUser(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initByID(runtime, args, "pagerduty.user", (*mqlPagerduty).userIndex)
}

func initPagerdutyTeam(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initByID(runtime, args, "pagerduty.team", (*mqlPagerduty).teamIndex)
}

func initPagerdutyService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initByID(runtime, args, "pagerduty.service", (*mqlPagerduty).serviceIndex)
}

func initPagerdutyEscalationPolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initByID(runtime, args, "pagerduty.escalationPolicy", (*mqlPagerduty).policyIndex)
}

func initPagerdutySchedule(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initByID(runtime, args, "pagerduty.schedule", (*mqlPagerduty).scheduleIndex)
}

func usersByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	r, err := root(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := r.userIndex()
	if err != nil {
		return nil, err
	}
	return pick(idx, ids), nil
}

func teamsByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	r, err := root(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := r.teamIndex()
	if err != nil {
		return nil, err
	}
	return pick(idx, ids), nil
}

func servicesByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	r, err := root(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := r.serviceIndex()
	if err != nil {
		return nil, err
	}
	return pick(idx, ids), nil
}

func policiesByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	r, err := root(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := r.policyIndex()
	if err != nil {
		return nil, err
	}
	return pick(idx, ids), nil
}

func schedulesByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	r, err := root(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := r.scheduleIndex()
	if err != nil {
		return nil, err
	}
	return pick(idx, ids), nil
}

// singleRef resolves one reference through resolve, returning nil when the id
// is empty or the account did not return the object. The caller marks the
// field null.
func singleRef[T any](runtime *plugin.Runtime, id string, resolve func(*plugin.Runtime, []string) ([]any, error)) (T, bool, error) {
	var zero T
	if id == "" {
		return zero, false, nil
	}
	list, err := resolve(runtime, []string{id})
	if err != nil {
		return zero, false, err
	}
	if len(list) == 0 {
		return zero, false, nil
	}
	v, ok := list[0].(T)
	return v, ok, nil
}

func (r *mqlPagerduty) abilities() ([]any, error) {
	var res struct {
		Abilities []string `json:"abilities"`
	}
	if err := client(r.MqlRuntime).Get(context.Background(), "/abilities", nil, &res); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(res.Abilities))
	for _, a := range res.Abilities {
		out = append(out, a)
	}
	return out, nil
}
