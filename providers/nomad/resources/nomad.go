// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/hashicorp/nomad/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/nomad/connection"
)

func nomadConnection(runtime *plugin.Runtime) *connection.NomadConnection {
	return runtime.Connection.(*connection.NomadConnection)
}

func nomadClient(runtime *plugin.Runtime) *api.Client {
	return nomadConnection(runtime).Client()
}

// mqlNomadInternal holds the lookup maps over the cached lists, built once on
// first use, so resolving a reference is a map lookup instead of a scan of
// the list. A map is only kept once its list was read without error.
type mqlNomadInternal struct {
	jobsByKey         once[map[string]*mqlNomadJob]
	namespacesByName  once[map[string]*mqlNomadNamespace]
	nodePoolsByName   once[map[string]*mqlNomadNodePool]
	policiesByName    once[map[string]*mqlNomadAclPolicy]
	rolesByID         once[map[string]*mqlNomadAclRole]
	authMethodsByName once[map[string]*mqlNomadAclAuthMethod]
	tokenLinks        once[*tokenLinks]
	rolesByPolicy     once[map[string][]any]
	jobPolicies       once[map[string][]any]
	jobsByPool        once[map[string][]any]
	jobDetails        jobDetailPrefetch
}

// indexList builds a map over a cached list of resources.
func indexList[T any](list *plugin.TValue[[]any], key func(T) string) (map[string]T, error) {
	if list.Error != nil {
		return nil, list.Error
	}
	m := make(map[string]T, len(list.Data))
	for _, item := range list.Data {
		v := item.(T)
		m[key(v)] = v
	}
	return m, nil
}

// rootNomad returns the cached root resource, whose lists resolve the typed
// references between resources, so a reference costs no extra API call.
func rootNomad(runtime *plugin.Runtime) (*mqlNomad, error) {
	res, err := CreateResource(runtime, "nomad", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlNomad), nil
}

// once memoizes one fetch per resource, so several fields that come from the
// same API record cost one request. Only a successful result is kept.
type once[T any] struct {
	mu      sync.Mutex
	value   T
	fetched bool
}

func (o *once[T]) get(fetch func() (T, error)) (T, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fetched {
		return o.value, nil
	}
	value, err := fetch()
	if err != nil {
		var zero T
		return zero, err
	}
	o.value, o.fetched = value, true
	return value, nil
}

// perPage is the page size of the list endpoints that paginate. Endpoints
// that do not paginate ignore it and return no next token.
const perPage = 1000

// maxPages stops a list whose next token never changes.
const maxPages = 10000

// paginate walks a list endpoint of the Nomad API page by page.
func paginate[T any](q api.QueryOptions, fetch func(*api.QueryOptions) ([]T, *api.QueryMeta, error)) ([]T, error) {
	q.PerPage = perPage
	var all []T
	seen := map[string]bool{}
	for range maxPages {
		page, meta, err := fetch(&q)
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		if meta == nil || meta.NextToken == "" {
			return all, nil
		}
		if seen[meta.NextToken] {
			return nil, errors.New("the Nomad API returned the same page token twice")
		}
		seen[meta.NextToken] = true
		q.NextToken = meta.NextToken
	}
	return nil, errors.New("the Nomad API returned too many pages")
}

// nonNil turns a missing map entry into an empty list.
func nonNil(list []any) []any {
	if list == nil {
		return []any{}
	}
	return list
}

func stringList(values []string) []any {
	res := make([]any, 0, len(values))
	for _, v := range values {
		res = append(res, v)
	}
	return res
}

func stringMap(values map[string]string) map[string]any {
	res := make(map[string]any, len(values))
	for k, v := range values {
		res[k] = v
	}
	return res
}

func seconds(d time.Duration) int64 {
	return int64(d / time.Second)
}

// timePtr returns nil for the zero time, so an unset time reports null
// instead of year 1.
func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// nanosTime reads a Unix time in nanoseconds, as Nomad reports SubmitTime.
func nanosTime(ns int64) *time.Time {
	if ns <= 0 {
		return nil
	}
	t := time.Unix(0, ns).UTC()
	return &t
}

func (r *mqlNomad) id() (string, error) {
	return "nomad", nil
}

func (r *mqlNomad) address() (string, error) {
	return nomadConnection(r.MqlRuntime).Address(), nil
}

func (r *mqlNomad) region() (string, error) {
	conn := nomadConnection(r.MqlRuntime)
	if conn.Region() != "" {
		return conn.Region(), nil
	}
	// The agent answers for its own region when none is named.
	info, err := conn.AgentInfo()
	if err != nil {
		return "", err
	}
	return info.Region, nil
}

func (r *mqlNomad) regions() ([]any, error) {
	regions, err := nomadClient(r.MqlRuntime).Regions().List()
	if err != nil {
		return nil, connection.Classify(err)
	}
	sort.Strings(regions)
	return stringList(regions), nil
}

// The namespace option of the connection limits namespaced lists; without it
// they cover every namespace the token can read.
func namespacedQuery(runtime *plugin.Runtime) api.QueryOptions {
	ns := nomadConnection(runtime).Namespace()
	if ns == "" {
		ns = "*"
	}
	return api.QueryOptions{Namespace: ns}
}

// stringArg reads a non-empty string init argument.
func stringArg(args map[string]*llx.RawData, key string) (string, bool) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return "", false
	}
	value, ok := raw.Value.(string)
	if !ok || value == "" {
		return "", false
	}
	return value, true
}
