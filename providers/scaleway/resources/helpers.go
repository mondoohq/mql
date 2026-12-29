// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"

	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/rs/zerolog/log"
	function "github.com/scaleway/scaleway-sdk-go/api/function/v1beta1"
	k8s "github.com/scaleway/scaleway-sdk-go/api/k8s/v1"
	rdb "github.com/scaleway/scaleway-sdk-go/api/rdb/v1"
	registry "github.com/scaleway/scaleway-sdk-go/api/registry/v1"
	vpcgw "github.com/scaleway/scaleway-sdk-go/api/vpcgw/v2"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/scaleway/connection"
)

// Scaleway IAM permission sets that grant read access to what this provider
// queries, recorded on a refusal.
const (
	permIAMReadOnly           = "IAMReadOnly"
	permProjectReadOnly       = "ProjectReadOnly"
	permInstancesReadOnly     = "InstancesReadOnly"
	permObjectReadOnly        = "ObjectStorageReadOnly"
	permRegistryReadOnly      = "ContainerRegistryReadOnly"
	permAuditTrailReadOnly    = "AuditTrailReadOnly"
	permSecretManagerReadOnly = "SecretManagerReadOnly"
	permKeyManagerReadOnly    = "KeyManagerReadOnly"
	permFunctionsReadOnly     = "FunctionsReadOnly"
	permContainersReadOnly    = "ContainersReadOnly"
	permDomainsDNSReadOnly    = "DomainsDNSReadOnly"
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

	// A region whose endpoint does not resolve does not offer the product.
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return llx.NotApplicable(err)
	}

	status := 0
	var resp *scw.ResponseError
	var s3Resp *smithyhttp.ResponseError
	switch {
	case errors.As(err, &resp):
		status = resp.StatusCode
	case errors.As(err, &s3Resp):
		status = s3Resp.HTTPStatusCode()
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) {
			switch apiErr.ErrorCode() {
			case "InvalidAccessKeyId", "SignatureDoesNotMatch":
				return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
			case "AccessDenied":
				return llx.Forbidden(err, opts...)
			}
		}
	default:
		return err
	}
	switch {
	case status == http.StatusUnauthorized:
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case status == http.StatusForbidden:
		return llx.Forbidden(err, opts...)
	case status == http.StatusNotFound:
		return llx.NotFound(err)
	case status == http.StatusGone:
		return llx.Gone(err)
	case status == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case status >= 500:
		return plugin.ClassifyHTTPStatus(err, status, nil)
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
// narrowed to the connection's --zones filter.
func listAllZones[T any](runtime *plugin.Runtime, available []scw.Zone, permissionSet string, list func(z scw.Zone) ([]T, error)) ([]T, error) {
	zones, err := conn(runtime).Zones(available)
	if err != nil {
		return nil, err
	}
	return listPartitions(zones, permissionSet, list)
}

// listAllRegions calls list against every region the product is offered in,
// narrowed to the connection's --regions filter.
func listAllRegions[T any](runtime *plugin.Runtime, available []scw.Region, permissionSet string, list func(r scw.Region) ([]T, error)) ([]T, error) {
	regions, err := conn(runtime).Regions(available)
	if err != nil {
		return nil, err
	}
	return listPartitions(regions, permissionSet, list)
}

// listBothDeletionStates lists the resources of one region that are scheduled
// for deletion and those that are not. Secret Manager and Key Manager answer
// one or the other per call, by default only those not scheduled, so a single
// call would hide every resource whose deletion was requested. A resource whose
// state changes between the two calls is in both answers and is returned once.
func listBothDeletionStates[T any](idOf func(*T) string, list func(scheduled bool) ([]*T, error)) ([]*T, error) {
	var out []*T
	seen := map[string]bool{}
	for _, scheduled := range []bool{false, true} {
		items, err := list(scheduled)
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if it == nil || seen[idOf(it)] {
				continue
			}
			seen[idOf(it)] = true
			out = append(out, it)
		}
	}
	return out, nil
}

// maxConcurrentPartitions bounds the concurrent list calls of one
// collection. Buckets are listed per region and project, so an organization
// with many projects would otherwise open hundreds of requests at once.
const maxConcurrentPartitions = 16

// listPartitions calls list against every partition (a zone, a region, or a
// region and project) concurrently and returns the items in partition order.
// A partition that refuses the call (ADR 046 §8) is logged and skipped so the
// other partitions' data survives; any other failure fails the whole list
// rather than presenting a partial one as complete.
func listPartitions[P fmt.Stringer, T any](partitions []P, permissionSet string, list func(p P) ([]T, error)) ([]T, error) {
	results := make([][]T, len(partitions))
	errs := make([]error, len(partitions))
	sem := make(chan struct{}, maxConcurrentPartitions)
	var wg sync.WaitGroup
	for i := range partitions {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			items, err := list(partitions[i])
			results[i] = items
			errs[i] = classifyError(err, permissionSet)
		})
	}
	wg.Wait()

	names := make([]string, len(partitions))
	for i := range partitions {
		names[i] = partitions[i].String()
	}
	return mergeZoneResults(names, results, errs)
}

// mergeZoneResults joins the per-partition answers in order. A refused
// partition is skipped so the others' data survives, but when none answered at all
// the refusal is returned: an empty list would claim the organization has
// none of the resource, which nothing established.
func mergeZoneResults[T any](zones []string, results [][]T, errs []error) ([]T, error) {
	var out []T
	var refusal error
	answered := false
	for i, z := range zones {
		if errs[i] != nil {
			if isRefusal(errs[i]) {
				log.Debug().Err(errs[i]).Str("partition", z).Msg("scaleway> skipping refused partition")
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

// mqlScalewayInternal holds the id indexes of the once-fetched lists and
// the per-region lists that sub-resources are served from.
type mqlScalewayInternal struct {
	indexes idIndexes
	// Container Registry images of a region, by namespace id
	registryImages partitionCache[scw.Region, map[string][]*registry.Image]
	// Public Gateway PAT rules of a zone, by gateway id
	patRules partitionCache[scw.Zone, map[string][]*vpcgw.PatRule]
	// Kubernetes Kapsule version catalog of a region
	k8sVersionCatalog partitionCache[scw.Region, []*k8s.Version]
	// Managed Database engine catalog of a region
	rdbEngineCatalog partitionCache[scw.Region, []*rdb.DatabaseEngine]
	// Serverless Functions runtime catalog of a region
	functionRuntimeCatalog partitionCache[scw.Region, []*function.Runtime]
}

// partitionCache holds one value per partition (a zone or a region), read
// with fetch on first use. Partitions are fetched independently. A refusal
// (a classified error of a kind that does not change on retry) is kept like
// a value; any other failure is not, so the next caller tries again.
type partitionCache[K comparable, V any] struct {
	mu      sync.Mutex
	entries map[K]*partitionEntry[V]
}

type partitionEntry[V any] struct {
	mu   sync.Mutex
	done bool
	val  V
	err  error
}

func (c *partitionCache[K, V]) get(key K, fetch func() (V, error)) (V, error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[K]*partitionEntry[V]{}
	}
	e, ok := c.entries[key]
	if !ok {
		e = &partitionEntry[V]{}
		c.entries[key] = e
	}
	c.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done {
		return e.val, e.err
	}
	v, err := fetch()
	if err != nil {
		if isLastingFailure(err) {
			e.err, e.done = err, true
		}
		var zero V
		return zero, err
	}
	e.val, e.done = v, true
	return v, nil
}

// isLastingFailure reports a classified failure that asking again would not
// change within a scan: a refusal, a missing resource, or a product that is
// not offered. Transient failures (rate limits, outages, transport errors)
// are not lasting.
func isLastingFailure(err error) bool {
	switch llx.KindOf(err) {
	case llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.ErrorKind_ERROR_KIND_FORBIDDEN,
		llx.ErrorKind_ERROR_KIND_NOT_FOUND, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE,
		llx.ErrorKind_ERROR_KIND_GONE:
		return true
	}
	return false
}

// groupBy groups items by key, keeping their order and skipping nil items.
func groupBy[T any, K comparable](items []*T, key func(*T) K) map[K][]*T {
	out := map[K][]*T{}
	for _, it := range items {
		if it == nil {
			continue
		}
		k := key(it)
		out[k] = append(out[k], it)
	}
	return out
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

// isS3Code reports an Object Storage error with one of the given codes.
func isS3Code(err error, codes ...string) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	for _, c := range codes {
		if apiErr.ErrorCode() == c {
			return true
		}
	}
	return false
}

// envNames returns the sorted names of environment variables. Values are
// dropped here, at the edge: plain variables often hold credentials too.
func envNames(vars map[string]string) []any {
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	slices.Sort(names)
	return strsToAny(names)
}
