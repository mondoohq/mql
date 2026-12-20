// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/scaleway/connection"
)

// Scaleway IAM permission sets that grant read access to what this provider
// queries, recorded on a refusal.
const (
	permIAMReadOnly       = "IAMReadOnly"
	permProjectReadOnly   = "ProjectReadOnly"
	permInstancesReadOnly = "InstancesReadOnly"
)

func conn(runtime *plugin.Runtime) *connection.ScalewayConnection {
	return runtime.Connection.(*connection.ScalewayConnection)
}

// classifyError turns a Scaleway API failure into an llx error kind (ADR
// 046). permissionSet is the permission set the call needed, recorded on a
// refusal. Anything that is not an API answer (a transport failure, a
// timeout) is returned unclassified.
func classifyError(err error, permissionSet string) error {
	if err == nil {
		return nil
	}
	var opts []llx.ErrorOption
	if permissionSet != "" {
		opts = append(opts, llx.WithPermissions(permissionSet))
	}

	var denied *scw.DeniedAuthenticationError
	if errors.As(err, &denied) {
		// Every later call with these credentials fails the same way.
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	}
	var perm *scw.PermissionsDeniedError
	if errors.As(err, &perm) {
		return llx.Forbidden(err, opts...)
	}
	var notFound *scw.ResourceNotFoundError
	if errors.As(err, &notFound) {
		return llx.NotFound(err)
	}

	var resp *scw.ResponseError
	if !errors.As(err, &resp) {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case resp.StatusCode == http.StatusForbidden:
		return llx.Forbidden(err, opts...)
	case resp.StatusCode == http.StatusNotFound:
		return llx.NotFound(err)
	case resp.StatusCode == http.StatusGone:
		return llx.Gone(err)
	case resp.StatusCode == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case resp.StatusCode >= 500:
		return llx.Unavailable(err)
	}
	return err
}

// isRefusal reports a failure that refuses one partition (one zone) rather
// than the whole query.
func isRefusal(err error) bool {
	switch llx.KindOf(err) {
	case llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE:
		return true
	}
	return false
}

// listAllZones calls list against every zone the product is offered in,
// narrowed to the connection's --zones filter, concurrently, and returns the
// items in zone order. A zone that refuses the call (ADR 046 §8) is logged
// and skipped so the other zones' data survives; any other failure fails the
// whole list rather than presenting a partial one as complete.
func listAllZones[T any](runtime *plugin.Runtime, available []scw.Zone, permissionSet string, list func(z scw.Zone) ([]T, error)) ([]T, error) {
	zones, err := conn(runtime).Zones(available)
	if err != nil {
		return nil, err
	}

	results := make([][]T, len(zones))
	errs := make([]error, len(zones))
	var wg sync.WaitGroup
	for i := range zones {
		wg.Go(func() {
			items, err := list(zones[i])
			results[i] = items
			errs[i] = classifyError(err, permissionSet)
		})
	}
	wg.Wait()

	names := make([]string, len(zones))
	for i := range zones {
		names[i] = string(zones[i])
	}
	return mergeZoneResults(names, results, errs)
}

// mergeZoneResults joins the per-zone answers in zone order. A refused zone
// is skipped so the others' data survives, but when no zone answered at all
// the refusal is returned: an empty list would claim the organization has
// none of the resource, which nothing established.
func mergeZoneResults[T any](zones []string, results [][]T, errs []error) ([]T, error) {
	var out []T
	var refusal error
	answered := false
	for i, z := range zones {
		if errs[i] != nil {
			if isRefusal(errs[i]) {
				log.Debug().Err(errs[i]).Str("zone", z).Msg("scaleway> skipping zone")
				if refusal == nil {
					refusal = errs[i]
				}
				continue
			}
			return nil, errs[i]
		}
		answered = true
		out = append(out, results[i]...)
	}
	if !answered && refusal != nil {
		return nil, refusal
	}
	return out, nil
}

// root returns the singleton scaleway resource whose list fields are the
// shared, once-fetched caches every cross-reference resolves through.
func root(runtime *plugin.Runtime) (*mqlScaleway, error) {
	res, err := NewResource(runtime, "scaleway", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlScaleway), nil
}

// mqlScalewayInternal holds the id indexes of the once-fetched lists.
type mqlScalewayInternal struct {
	indexes idIndexes
}

// idIndexes maps each list a lookup ran against to an id index of it, built
// on the first lookup. A list is known by the address of its first element
// and its length: a resolved list field hands out the same slice every time,
// so every resource that resolves references through it shares one index
// instead of scanning the list per lookup.
type idIndexes struct {
	mu sync.Mutex
	m  map[listKey]map[string]any
}

type listKey struct {
	first *any
	n     int
}

func (x *idIndexes) get(list []any, build func() map[string]any) map[string]any {
	key := listKey{first: &list[0], n: len(list)}
	x.mu.Lock()
	defer x.mu.Unlock()
	if idx, ok := x.m[key]; ok {
		return idx
	}
	if x.m == nil {
		x.m = map[listKey]map[string]any{}
	}
	idx := build()
	x.m[key] = idx
	return idx
}

// indexByID returns the id index of list, built once per list and kept on the
// root resource.
func indexByID[R any](runtime *plugin.Runtime, list []any, idOf func(R) string) (map[string]any, error) {
	if len(list) == 0 {
		return nil, nil
	}
	build := func() map[string]any {
		idx := make(map[string]any, len(list))
		for _, e := range list {
			if r, ok := e.(R); ok {
				idx[idOf(r)] = e
			}
		}
		return idx
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	return rt.indexes.get(list, build), nil
}

// lookupByID returns the entry of list whose id (as read by idOf) is id.
func lookupByID[R any](runtime *plugin.Runtime, list []any, id string, idOf func(R) string) (R, bool, error) {
	var zero R
	if id == "" {
		return zero, false, nil
	}
	idx, err := indexByID(runtime, list, idOf)
	if err != nil {
		return zero, false, err
	}
	e, ok := idx[id]
	if !ok {
		return zero, false, nil
	}
	r, ok := e.(R)
	return r, ok, nil
}

// pickIndexed returns the entries of list whose id is in ids, in the order
// of ids. Ids that are not in the list are skipped: the list is complete for
// what the connection covers, so a miss is a resource outside it.
func pickIndexed[R any](runtime *plugin.Runtime, list []any, ids []string, idOf func(R) string) ([]any, error) {
	out := []any{}
	if len(ids) == 0 {
		return out, nil
	}
	idx, err := indexByID(runtime, list, idOf)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if e, ok := idx[id]; ok {
			out = append(out, e)
		}
	}
	return out, nil
}

// filterList returns the entries of list for which keep holds.
func filterList[R any](list []any, keep func(R) bool) []any {
	out := []any{}
	for _, e := range list {
		if r, ok := e.(R); ok && keep(r) {
			out = append(out, e)
		}
	}
	return out
}

// strPtr returns the value of p, or "" when p is nil.
func strPtr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// sizeInGB converts a byte size to GB as Scaleway counts them (10^9 bytes).
func sizeInGB(s scw.Size) int64 {
	return int64(s / scw.GB)
}

// durationSeconds converts an optional Scaleway duration to whole seconds.
// An absent duration reads 0. Use it only where the API documents 0 as the
// meaning of an absent value; elsewhere use nullableSeconds.
func durationSeconds(d *scw.Duration) int64 {
	if d == nil {
		return 0
	}
	return d.Seconds
}

// nullableSeconds converts an optional Scaleway duration to whole seconds
// and marks the field null when the duration is absent, so an unset value
// does not read as 0 seconds.
func nullableSeconds(field *plugin.TValue[int64], d *scw.Duration) int64 {
	if d == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0
	}
	return d.Seconds
}

func tagsToAny(tags []string) []any {
	out := make([]any, 0, len(tags))
	for _, t := range tags {
		out = append(out, t)
	}
	return out
}

func strsToAny(ss []string) []any {
	return tagsToAny(ss)
}
