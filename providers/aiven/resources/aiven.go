// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aiven/go-client-codegen/handler/organization"
	"github.com/aiven/go-client-codegen/handler/project"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aiven/connection"
)

func (r *mqlAiven) id() (string, error) {
	return "aiven", nil
}

func aivenConn(runtime *plugin.Runtime) *connection.AivenConnection {
	return runtime.Connection.(*connection.AivenConnection)
}

// --- cached reads ----------------------------------------------------------
//
// Every list the provider reads goes through the connection cache, so typed
// references resolve against a list that was already fetched instead of
// issuing a request per reference.

func listOrganizations(conn *connection.AivenConnection) ([]organization.OrganizationOut, error) {
	return connection.Cached(conn, "organizations", func() ([]organization.OrganizationOut, error) {
		res, err := conn.Client().UserOrganizationsList(context.Background())
		return res, connection.Classify(err)
	})
}

func listProjects(conn *connection.AivenConnection) ([]project.ProjectOut, error) {
	return connection.Cached(conn, "projects", func() ([]project.ProjectOut, error) {
		// The organization projects API that replaces it lists one organization
		// at a time and returns neither the default cloud nor the payment method.
		res, err := conn.Client().ProjectList(context.Background()) //nolint:staticcheck // SA1019: no replacement returns the same fields
		if err != nil {
			return nil, connection.Classify(err)
		}
		if res == nil {
			return nil, nil
		}
		warnIfCapped(len(res.Projects), "projects", "")
		return res.Projects, nil
	})
}

func findProject(conn *connection.AivenConnection, name string) (*project.ProjectOut, error) {
	byName, err := cachedIndex(conn, "projects", func() ([]project.ProjectOut, error) { return listProjects(conn) },
		func(p *project.ProjectOut) string { return p.ProjectName })
	if err != nil {
		return nil, err
	}
	return byName[name], nil
}

// sdkListLimit is the limit the SDK adds to every request that sets none.
const sdkListLimit = 999

// isCapped reports whether a list is as long as the SDK's request limit, so
// that it may have been cut off.
func isCapped(n int) bool {
	return n >= sdkListLimit
}

// warnIfCapped logs a list that may be incomplete. The API documents no paging
// for these lists and its responses carry no cursor or total, so there is no
// next page to ask for; a shorter list must at least not pass unnoticed,
// since it satisfies every assertion made about its members.
func warnIfCapped(n int, what, scope string) {
	if isCapped(n) {
		log.Warn().Int("count", n).Str("scope", scope).
			Msgf("aiven> the list of %s reached the API client's limit of %d and may be incomplete", what, sdkListLimit)
	}
}

// cachedIndex maps a cached list by key, built once per connection under the
// same cache as the list. The map holds pointers into the cached slice rather
// than copies. The first record wins when two share a key, matching what a
// linear scan would return.
func cachedIndex[K comparable, T any](conn *connection.AivenConnection, key string, list func() ([]T, error), keyOf func(*T) K) (map[K]*T, error) {
	return connection.Cached(conn, key+"#index", func() (map[K]*T, error) {
		items, err := list()
		if err != nil {
			return nil, err
		}
		return indexBy(items, keyOf), nil
	})
}

func indexBy[K comparable, T any](items []T, keyOf func(*T) K) map[K]*T {
	byKey := make(map[K]*T, len(items))
	for i := range items {
		k := keyOf(&items[i])
		if _, dup := byKey[k]; !dup {
			byKey[k] = &items[i]
		}
	}
	return byKey
}

// maxConcurrentRequests bounds how many API requests a fan-out over projects
// or user groups has in flight. The SDK retries 429 responses, and a small
// bound keeps a large organization from tripping the rate limit at all.
const maxConcurrentRequests = 6

// forEachBounded calls fn for every index in [0, n) with at most
// maxConcurrentRequests calls running at once, and returns when all are done.
// fn writes its result into a slot addressed by the index, so the outcome
// does not depend on the order the calls finish in.
func forEachBounded(n int, fn func(i int)) {
	if n == 0 {
		return
	}
	sem := make(chan struct{}, maxConcurrentRequests)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

// --- root -----------------------------------------------------------------

func (r *mqlAiven) organizations() ([]any, error) {
	orgs, err := listOrganizations(aivenConn(r.MqlRuntime))
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(orgs))
	for i := range orgs {
		o, err := newOrganization(r.MqlRuntime, &orgs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

func (r *mqlAiven) projects() ([]any, error) {
	projects, err := listProjects(aivenConn(r.MqlRuntime))
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(projects))
	for i := range projects {
		p, err := newProject(r.MqlRuntime, &projects[i])
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

// --- helpers --------------------------------------------------------------

// timeData reports a zero time as null: the API omits a timestamp it does not
// have, and the SDK decodes that to the zero value.
func timeData(t time.Time) *llx.RawData {
	if t.IsZero() {
		return llx.NilData
	}
	return llx.TimeData(t)
}

func timePtrData(t *time.Time) *llx.RawData {
	if t == nil {
		return llx.NilData
	}
	return timeData(*t)
}

// parseTime parses an RFC 3339 timestamp, or returns nil.
func parseTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999"} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

func strPtr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func strSlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

func strMap(in map[string]string) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func intPtrData(i *int) *llx.RawData {
	if i == nil {
		return llx.NilData
	}
	return llx.IntData(int64(*i))
}

func boolPtrData(b *bool) *llx.RawData {
	if b == nil {
		return llx.NilData
	}
	return llx.BoolData(*b)
}

// stringArg reads a string init argument. It reports false when the argument
// is absent or empty.
func stringArg(args map[string]*llx.RawData, key string) (string, bool) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return "", false
	}
	s, ok := raw.Value.(string)
	if !ok || s == "" {
		return "", false
	}
	return s, true
}

// describeLookup renders the non-empty selection arguments of a lookup for an
// error message, for example `with id "x" and name "y"`.
func describeLookup(args map[string]string) string {
	keys := make([]string, 0, len(args))
	for k, v := range args {
		if v != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %q", k, args[k]))
	}
	return "with " + strings.Join(parts, " and ")
}

// setNull marks a singular resource field as resolved to null.
func setNull[T any](v *plugin.TValue[T]) {
	v.State = plugin.StateIsSet | plugin.StateIsNull
}
