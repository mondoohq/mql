// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: the shape is the domain answer in the Shodan API documentation,
// split over two pages. No live account showed a refused second page.
func TestDomainPages(t *testing.T) {
	const (
		path  = "/dns/domain/example.com"
		page2 = path + "?page=2"
		first = `{"domain": "example.com", "tags": ["ipv6"], "more": true, "subdomains": ["www"], "data": [
			{"subdomain": "www", "type": "A", "value": "203.0.113.7", "last_seen": "2026-12-01T22:23:15.978799+00:00"}]}`
		second = `{"domain": "example.com", "tags": ["ipv6"], "more": false, "subdomains": ["old"], "data": [
			{"subdomain": "old", "type": "A", "value": "203.0.113.8", "last_seen": "2026-12-01T22:23:15.978799+00:00"}]}`
	)
	domain := func(t *testing.T, answers map[string]fakeAnswer) (*mqlShodanDomain, *fakeAPI) {
		runtime, api := fakeRuntime(t, answers)
		res, err := CreateResource(runtime, "shodan.domain", map[string]*llx.RawData{"name": llx.StringData("example.com")})
		require.NoError(t, err)
		return res.(*mqlShodanDomain), api
	}

	t.Run("all pages", func(t *testing.T) {
		d, _ := domain(t, map[string]fakeAnswer{path: {200, first}, page2: {200, second}})
		assert.Equal(t, []any{"www", "old"}, d.GetSubdomains().Data)
		assert.Len(t, d.GetNsrecords().Data, 2)
		truncated := d.GetTruncated()
		require.NoError(t, truncated.Error)
		assert.False(t, truncated.IsNull())
		assert.False(t, truncated.Data)
	})

	t.Run("refused later page keeps the pages already read", func(t *testing.T) {
		d, api := domain(t, map[string]fakeAnswer{path: {200, first}, page2: {403, `{"error": "Access denied"}`}})
		records := d.GetNsrecords()
		require.NoError(t, records.Error)
		require.Len(t, records.Data, 1)
		assert.Equal(t, "203.0.113.7", records.Data[0].(*mqlShodanNsrecord).Value.Data)
		assert.Equal(t, []any{"www"}, d.GetSubdomains().Data)
		assert.Equal(t, []any{"ipv6"}, d.GetTags().Data)
		assert.True(t, d.GetTruncated().Data)
		assert.ErrorIs(t, d.GetHosts().Error, llx.ErrForbidden, "a partial host list must not read as complete")
		assert.Equal(t, []string{path, page2}, api.requests)
	})

	t.Run("outage on a later page is an error", func(t *testing.T) {
		d, _ := domain(t, map[string]fakeAnswer{path: {200, first}, page2: {503, "unavailable"}})
		assert.ErrorContains(t, d.GetNsrecords().Error, "unavailable")
		assert.Error(t, d.GetTruncated().Error)
	})

	t.Run("key rejected on a later page is an error", func(t *testing.T) {
		d, _ := domain(t, map[string]fakeAnswer{path: {200, first}, page2: {401, `{"error": "Invalid API key"}`}})
		assert.ErrorContains(t, d.GetNsrecords().Error, "Invalid API key")
		assert.Error(t, d.GetTruncated().Error)
	})

	t.Run("refused first page is an error on every field", func(t *testing.T) {
		d, api := domain(t, map[string]fakeAnswer{path: {403, `{"error": "Access denied"}`}})
		assert.ErrorIs(t, d.GetTags().Error, llx.ErrForbidden)
		assert.ErrorIs(t, d.GetNsrecords().Error, llx.ErrForbidden)
		assert.ErrorIs(t, d.GetHosts().Error, llx.ErrForbidden)
		assert.ErrorIs(t, d.GetTruncated().Error, llx.ErrForbidden)
		assert.Len(t, api.requests, 1, "a refused lookup must not be repeated for each field")
	})
}
