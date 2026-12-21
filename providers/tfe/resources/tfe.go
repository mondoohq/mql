// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-tfe"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tfe/connection"
)

// pageSize is the largest page the API serves.
const pageSize = 100

func tfeConn(runtime *plugin.Runtime) *connection.TfeConnection {
	return runtime.Connection.(*connection.TfeConnection)
}

// classify turns a go-tfe error into a classified llx error where the kind is
// certain. go-tfe maps a 401 to ErrUnauthorized. A 404 is ambiguous on this
// API, which answers 404 both for a missing object and for one the token may
// not read, so it stays unclassified.
func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, tfe.ErrUnauthorized) {
		return llx.Unauthenticated(err)
	}
	return err
}

// paginate walks a page-numbered list until the API reports no next page. A
// next page that does not move forward is reported as malformed data rather
// than looping forever or returning a silently truncated list.
func paginate[T any](fetch func(opts tfe.ListOptions) ([]T, *tfe.Pagination, error)) ([]T, error) {
	out := []T{}
	page := 1
	for {
		items, p, err := fetch(tfe.ListOptions{PageNumber: page, PageSize: pageSize})
		if err != nil {
			return nil, classify(err)
		}
		out = append(out, items...)
		if p == nil || p.NextPage == 0 {
			return out, nil
		}
		if p.NextPage <= page {
			return nil, llx.MalformedData(fmt.Errorf("pagination did not advance: page %d reported next page %d", page, p.NextPage))
		}
		page = p.NextPage
	}
}

// memoList runs a list call once per connection and key.
func memoList[T any](runtime *plugin.Runtime, key string, fn func() ([]T, error)) ([]T, error) {
	v, err := tfeConn(runtime).Memo(key, func() (any, error) { return fn() })
	if err != nil {
		return nil, err
	}
	return v.([]T), nil
}

// memoIndex returns a map from ID to item over a memoized list, built once per
// connection and key next to the list it indexes. Lookups by ID from many
// children (a team access entry's team, a variable set's workspaces) then cost
// a map read instead of a scan of the list.
func memoIndex[T any](runtime *plugin.Runtime, key string, list func() ([]*T, error), id func(*T) string) (map[string]*T, error) {
	v, err := tfeConn(runtime).Memo("index/"+key, func() (any, error) {
		items, err := list()
		if err != nil {
			return nil, err
		}
		return indexByID(items, id), nil
	})
	if err != nil {
		return nil, err
	}
	return v.(map[string]*T), nil
}

// indexByID maps each non-nil item with a non-empty ID to itself. A repeated
// ID keeps its first item.
func indexByID[T any](items []*T, id func(*T) string) map[string]*T {
	out := make(map[string]*T, len(items))
	for _, item := range items {
		if item == nil {
			continue
		}
		key := id(item)
		if key == "" {
			continue
		}
		if _, ok := out[key]; !ok {
			out[key] = item
		}
	}
	return out
}

// cachedResource returns the resource already created under name and id, so a
// reference resolved many times does not rebuild its arguments every time.
func cachedResource[T plugin.Resource](runtime *plugin.Runtime, name, id string) (T, bool) {
	var zero T
	x, ok := runtime.Resources.Get(name + "\x00" + id)
	if !ok {
		return zero, false
	}
	res, ok := x.(T)
	return res, ok
}

// fanOutLimit bounds the requests a reverse edge (a team's workspace access)
// runs at once. go-tfe's own limiter keeps the total under the API's rate
// limit.
const fanOutLimit = 4

// fanOut calls fn for every key with at most limit calls in flight and
// returns the results in the order of keys. The first error wins.
func fanOut[T any](keys []string, limit int, fn func(key string) (T, error)) ([]T, error) {
	out := make([]T, len(keys))
	errs := make([]error, len(keys))
	sem := make(chan struct{}, max(limit, 1))
	var wg sync.WaitGroup
	for i, key := range keys {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out[i], errs[i] = fn(key)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// urlWithoutUserinfo drops a `user:password@` part from a URL, so a credential
// someone wrote into a VCS address never reaches a field. Everything else
// (scheme, host, port, path) is kept. A `user:password@host` without a scheme
// keeps only what follows the `@`. A value that does not parse as a URL but
// still carries an `@` in its authority loses everything up to that `@`.
func urlWithoutUserinfo(raw string) string {
	if raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err == nil {
		// Without "//" url.Parse reads `user:password@host` as scheme `user`
		// and an opaque rest, so the credential sits in Opaque.
		if u.Opaque != "" {
			if at := strings.LastIndex(u.Opaque, "@"); at >= 0 {
				return u.Opaque[at+1:]
			}
			return raw
		}
		if u.User == nil {
			return raw
		}
		u.User = nil
		return u.String()
	}
	scheme, rest, found := strings.Cut(raw, "://")
	if !found {
		scheme, rest = "", raw
	}
	authority, path, _ := strings.Cut(rest, "/")
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return raw
	}
	out := authority[at+1:]
	if path != "" || strings.Contains(rest, "/") {
		out += "/" + path
	}
	if scheme != "" {
		out = scheme + "://" + out
	}
	return out
}

// timePtr maps the zero time, which go-tfe leaves for an absent timestamp, to
// null.
func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// dictData returns a dict value, or null for a nil map.
func dictData(m map[string]any) *llx.RawData {
	if m == nil {
		return llx.NilData
	}
	return llx.DictData(m)
}

func strSliceToAny(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

// setNull marks a singular resource field as resolved to null.
func setNull[T any](v *plugin.TValue[T]) {
	v.State = plugin.StateIsSet | plugin.StateIsNull
}

func (r *mqlTfe) id() (string, error) {
	return "tfe", nil
}

func (r *mqlTfe) hostname() (string, error) {
	return tfeConn(r.MqlRuntime).Hostname(), nil
}

func listOrganizations(runtime *plugin.Runtime) ([]*tfe.Organization, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "organizations", func() ([]*tfe.Organization, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.Organization, *tfe.Pagination, error) {
			res, err := client.Organizations.List(context.Background(), &tfe.OrganizationListOptions{ListOptions: opts})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

// organizations lists the organizations the token can read. A connection
// scoped to one organization returns only that organization.
func (r *mqlTfe) organizations() ([]any, error) {
	if name := tfeConn(r.MqlRuntime).Organization(); name != "" {
		org, err := readOrganization(r.MqlRuntime, name)
		if err != nil {
			return nil, err
		}
		res, err := newMqlTfeOrganization(r.MqlRuntime, org)
		if err != nil {
			return nil, err
		}
		return []any{res}, nil
	}

	orgs, err := listOrganizations(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(orgs))
	for _, org := range orgs {
		res, err := newMqlTfeOrganization(r.MqlRuntime, org)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func readCurrentUser(runtime *plugin.Runtime) (*tfe.User, error) {
	client := tfeConn(runtime).Client()
	v, err := tfeConn(runtime).Memo("currentUser", func() (any, error) {
		u, err := client.Users.ReadCurrent(context.Background())
		return u, classify(err)
	})
	if err != nil {
		return nil, err
	}
	return v.(*tfe.User), nil
}

func (r *mqlTfe) currentUser() (*mqlTfeUser, error) {
	u, err := readCurrentUser(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return newMqlTfeUser(r.MqlRuntime, u)
}

// userTokens lists the API tokens of the account behind the connection's
// token. The API lists tokens only for the authenticated account.
func (r *mqlTfe) userTokens() ([]any, error) {
	u, err := readCurrentUser(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	client := tfeConn(r.MqlRuntime).Client()
	path := fmt.Sprintf("users/%s/authentication-tokens", url.PathEscape(u.ID))
	tokens, err := paginate(func(opts tfe.ListOptions) ([]*tfe.UserToken, *tfe.Pagination, error) {
		// go-tfe's UserTokens.List reads the first page only, so the request is
		// built here with page parameters.
		req, err := client.NewRequest("GET", path, &opts)
		if err != nil {
			return nil, nil, err
		}
		list := &tfe.UserTokenList{}
		if err := req.Do(context.Background(), list); err != nil {
			return nil, nil, err
		}
		return list.Items, list.Pagination, nil
	})
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(tokens))
	for _, t := range tokens {
		res, err := CreateResource(r.MqlRuntime, "tfe.userToken", map[string]*llx.RawData{
			"__id":        llx.StringData(t.ID),
			"id":          llx.StringData(t.ID),
			"description": llx.StringData(t.Description),
			"createdAt":   llx.TimeDataPtr(timePtr(t.CreatedAt)),
			"lastUsedAt":  llx.TimeDataPtr(timePtr(t.LastUsedAt)),
			"expiresAt":   llx.TimeDataPtr(timePtr(t.ExpiredAt)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func newMqlTfeUser(runtime *plugin.Runtime, u *tfe.User) (*mqlTfeUser, error) {
	var twoFactorEnabled, twoFactorVerified *bool
	if u.TwoFactor != nil {
		twoFactorEnabled = &u.TwoFactor.Enabled
		twoFactorVerified = &u.TwoFactor.Verified
	}
	if cached, ok := cachedResource[*mqlTfeUser](runtime, "tfe.user", u.ID); ok {
		return cached, nil
	}
	res, err := CreateResource(runtime, "tfe.user", map[string]*llx.RawData{
		"__id":              llx.StringData(u.ID),
		"id":                llx.StringData(u.ID),
		"username":          llx.StringData(u.Username),
		"email":             llx.StringData(u.Email),
		"isServiceAccount":  llx.BoolData(u.IsServiceAccount),
		"twoFactorEnabled":  llx.BoolDataPtr(twoFactorEnabled),
		"twoFactorVerified": llx.BoolDataPtr(twoFactorVerified),
		"isAdmin":           llx.BoolDataPtr(u.IsAdmin),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTfeUser), nil
}
