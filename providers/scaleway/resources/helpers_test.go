// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	instance "github.com/scaleway/scaleway-sdk-go/api/instance/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// apiError makes a real SDK call against a server that answers with the
// given status and body, so the error is built by the SDK's own decoder.
func apiError(t *testing.T, status int, body string) error {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	client, err := scw.NewClient(
		scw.WithAuth("SCWXXXXXXXXXXXXXXXXX", "11111111-1111-1111-1111-111111111111"),
		scw.WithAPIURL(srv.URL),
		scw.WithHTTPClient(srv.Client()),
	)
	require.NoError(t, err)
	_, err = instance.NewAPI(client).ListServers(&instance.ListServersRequest{Zone: scw.ZoneFrPar1})
	require.Error(t, err)
	return err
}

// deletionStateClient is a client against an API that, like Secret Manager and
// Key Manager, answers scheduled when scheduled_for_deletion is true and active
// otherwise.
func deletionStateClient(t *testing.T, active, scheduled string) *scw.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := active
		if r.URL.Query().Get("scheduled_for_deletion") == "true" {
			body = scheduled
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	client, err := scw.NewClient(
		scw.WithAuth("SCWXXXXXXXXXXXXXXXXX", "11111111-1111-1111-1111-111111111111"),
		scw.WithAPIURL(srv.URL),
		scw.WithHTTPClient(srv.Client()),
	)
	require.NoError(t, err)
	return client
}

func TestListBothDeletionStatesFailsOnEitherCall(t *testing.T) {
	// Synthetic: one of the two calls fails. A list with only the other half
	// would read as complete; no target showed this.
	idOf := func(s *string) string { return *s }
	for _, failing := range []bool{false, true} {
		_, err := listBothDeletionStates(idOf, func(scheduled bool) ([]*string, error) {
			if scheduled == failing {
				return nil, errors.New("503")
			}
			return []*string{new(string)}, nil
		})
		assert.ErrorContains(t, err, "503")
	}
}

func TestClassifyError(t *testing.T) {
	// Synthetic: error bodies from https://www.scaleway.com/en/developers/api/#errors
	cases := []struct {
		name   string
		status int
		body   string
		kind   llx.ErrorKind
	}{
		{"permissions denied", 403, `{"type":"permissions_denied","message":"insufficient permissions","details":[{"resource":"instance_server","action":"read"}]}`, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"denied authentication", 401, `{"type":"denied_authentication","method":"api_key","reason":"expired","message":"authentication is denied"}`, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"plain 401", 401, `{"message":"authentication is denied"}`, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"not found", 404, `{"type":"not_found","resource":"instance_server","resource_id":"abc","message":"resource is not found"}`, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{"rate limited", 429, `{"message":"too many requests"}`, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{"server error", 503, `{"message":"service unavailable"}`, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := classifyError(apiError(t, tc.status, tc.body), permInstancesReadOnly)
			assert.Equal(t, tc.kind, llx.KindOf(err))
		})
	}

	t.Run("refusal names the permission set", func(t *testing.T) {
		err := classifyError(apiError(t, 403, `{"type":"permissions_denied","details":[]}`), permInstancesReadOnly)
		var lerr *llx.Error
		require.ErrorAs(t, err, &lerr)
		assert.Contains(t, lerr.Permissions, permInstancesReadOnly)
	})

	t.Run("transport errors stay unclassified", func(t *testing.T) {
		// Synthetic: a failure that is not an API answer.
		err := classifyError(errors.New("dial tcp: connection refused"), permInstancesReadOnly)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})

	assert.NoError(t, classifyError(nil, ""))
}

func TestMergeZoneResults(t *testing.T) {
	// Synthetic: per-zone partial results (ADR 046 §8); no target showed this.
	forbidden := llx.Forbidden(errors.New("denied"))
	zones := []string{"fr-par-1", "nl-ams-1"}

	t.Run("refused zone is skipped", func(t *testing.T) {
		out, err := mergeZoneResults(zones, [][]string{nil, {"b"}}, []error{forbidden, nil})
		require.NoError(t, err)
		assert.Equal(t, []string{"b"}, out)
	})

	t.Run("every zone refused is an error, not an empty list", func(t *testing.T) {
		_, err := mergeZoneResults(zones, [][]string{nil, nil}, []error{forbidden, forbidden})
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})

	t.Run("other failures fail the list", func(t *testing.T) {
		_, err := mergeZoneResults(zones, [][]string{{"a"}, nil}, []error{nil, errors.New("timeout")})
		assert.ErrorContains(t, err, "timeout")
	})

	t.Run("empty zones are an empty answer", func(t *testing.T) {
		out, err := mergeZoneResults(zones, [][]string{nil, nil}, []error{nil, nil})
		require.NoError(t, err)
		assert.Empty(t, out)
	})
}

func TestConversions(t *testing.T) {
	// Synthetic: unit conversions; no target showed this.
	assert.Equal(t, int64(20), sizeInGB(20*scw.GB))
	assert.Equal(t, int64(0), durationSeconds(nil), "an absent API key expiration is no limit")
	assert.Equal(t, int64(7776000), durationSeconds(&scw.Duration{Seconds: 7776000}))
	assert.Equal(t, "", strPtr(nil))
	assert.Equal(t, "", enumString(instance.ArchUnknownArch))
	assert.Equal(t, "arm64", enumString(instance.ArchArm64))
}

func TestNullableSeconds(t *testing.T) {
	// Synthetic: an unset grace period or session duration; no target showed this.
	var field plugin.TValue[int64]
	assert.Equal(t, int64(0), nullableSeconds(&field, nil))
	assert.True(t, field.IsNull(), "an absent duration is null, not 0 seconds")
	assert.True(t, field.IsSet())

	// Synthetic: a set duration of one hour.
	field = plugin.TValue[int64]{}
	assert.Equal(t, int64(3600), nullableSeconds(&field, &scw.Duration{Seconds: 3600}))
	assert.False(t, field.IsSet(), "a present duration leaves the field to the runtime")
}

func TestSizeInGB(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/instance/#path-volumes-list-volumes
	var v instance.Volume
	require.NoError(t, json.Unmarshal([]byte(`{"id":"vol-root","name":"root","size":20000000000,"volume_type":"l_ssd","state":"available","zone":"fr-par-1"}`), &v))
	assert.Equal(t, int64(20), sizeInGB(v.Size))
}

// testRuntime is a runtime without a connection, for resolving references
// between resources the test creates itself.
func testRuntime() *plugin.Runtime {
	return plugin.NewRuntime(nil, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

func testProjects(t *testing.T, runtime *plugin.Runtime, ids ...string) []any {
	t.Helper()
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		p, err := CreateResource(runtime, "scaleway.project", map[string]*llx.RawData{
			"__id": llx.StringData("scaleway.project/" + id),
			"id":   llx.StringData(id),
		})
		require.NoError(t, err)
		out = append(out, p)
	}
	return out
}

func TestLookupByID(t *testing.T) {
	// Synthetic: lookups into a list of three projects.
	runtime := testRuntime()
	list := testProjects(t, runtime, "p1", "p2", "p3")
	calls := 0
	idOf := func(p *mqlScalewayProject) string { calls++; return p.Id.Data }

	p, ok, err := lookupByID(runtime, list, "p2", idOf)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Same(t, list[1], p)
	built := calls

	_, ok, err = lookupByID(runtime, list, "p9", idOf)
	require.NoError(t, err)
	assert.False(t, ok, "an id outside the list is a miss")
	_, ok, err = lookupByID(runtime, list, "", idOf)
	require.NoError(t, err)
	assert.False(t, ok)

	got, err := pickIndexed(runtime, list, []string{"p3", "p9", "p1"}, idOf)
	require.NoError(t, err)
	assert.Equal(t, []any{list[2], list[0]}, got, "order of ids, misses skipped")
	assert.Equal(t, built, calls, "the index is built once per list")

	// Another list gets its own index.
	other := testProjects(t, runtime, "q1")
	q, ok, err := lookupByID(runtime, other, "q1", idOf)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Same(t, other[0], q)
	_, ok, err = lookupByID(runtime, other, "p1", idOf)
	require.NoError(t, err)
	assert.False(t, ok)

	empty, err := pickIndexed(runtime, nil, []string{"p1"}, idOf)
	require.NoError(t, err)
	assert.Empty(t, empty)
}

func TestClassifyDNSNotFound(t *testing.T) {
	// Synthetic: a region whose endpoint does not resolve; no target showed this.
	err := classifyError(&net.DNSError{Err: "no such host", Name: "s3.xx-yyy.scw.cloud", IsNotFound: true}, permObjectReadOnly)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err))
	assert.True(t, isRefusal(err), "a region without the product is skipped, not fatal")
}

type testPartition string

func (p testPartition) String() string { return string(p) }

func TestListPartitionsBoundsConcurrency(t *testing.T) {
	// Synthetic: many partitions; no target showed this.
	parts := make([]testPartition, 100)
	for i := range parts {
		parts[i] = testPartition(fmt.Sprint(i))
	}
	var mu sync.Mutex
	running, peak := 0, 0
	out, err := listPartitions(parts, "", func(p testPartition) ([]string, error) {
		mu.Lock()
		running++
		peak = max(peak, running)
		mu.Unlock()
		time.Sleep(time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
		return []string{string(p)}, nil
	})
	require.NoError(t, err)
	assert.Len(t, out, 100)
	assert.Equal(t, "0", out[0], "results keep partition order")
	assert.Equal(t, "99", out[99])
	assert.LessOrEqual(t, peak, maxConcurrentPartitions)
}

func TestPartitionCache(t *testing.T) {
	var c partitionCache[scw.Region, int]
	calls := 0
	fetch := func() (int, error) { calls++; return 42, nil }

	v, err := c.get(scw.RegionFrPar, fetch)
	require.NoError(t, err)
	assert.Equal(t, 42, v)
	_, err = c.get(scw.RegionFrPar, fetch)
	require.NoError(t, err)
	assert.Equal(t, 1, calls, "a partition is fetched once")

	// Synthetic: a failed fetch is not kept; the next caller fetches again.
	_, err = c.get(scw.RegionNlAms, func() (int, error) { calls++; return 0, errors.New("503") })
	require.Error(t, err)
	v, err = c.get(scw.RegionNlAms, fetch)
	require.NoError(t, err)
	assert.Equal(t, 42, v)
	assert.Equal(t, 3, calls)
}

func TestPartitionCacheKeepsRefusals(t *testing.T) {
	// Synthetic: a refused partition is asked once; an outage is asked again.
	var c partitionCache[scw.Region, int]
	calls := 0
	forbidden := func() (int, error) { calls++; return 0, llx.Forbidden(errors.New("403")) }
	for i := 0; i < 3; i++ {
		_, err := c.get(scw.RegionFrPar, forbidden)
		require.ErrorIs(t, err, llx.ErrForbidden)
	}
	assert.Equal(t, 1, calls)

	calls = 0
	unavailable := func() (int, error) { calls++; return 0, llx.Unavailable(errors.New("503")) }
	for i := 0; i < 2; i++ {
		_, err := c.get(scw.RegionNlAms, unavailable)
		require.Error(t, err)
	}
	assert.Equal(t, 2, calls)
}
