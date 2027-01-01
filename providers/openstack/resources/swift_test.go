// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/objectstorage/v1/containers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// None of these cases was measured on a live Swift cluster. The header shapes
// follow the Swift API reference and the Swift middleware sources.

func TestParseAccountACL(t *testing.T) {
	t.Run("all three levels", func(t *testing.T) {
		// Synthetic: the documented X-Account-Access-Control shape; no target showed this.
		acl, err := parseAccountACL(`{"admin":["test:tester3"],"read-write":["test2","test:tester"],"read-only":["bob"]}`)
		require.NoError(t, err)
		require.NotNil(t, acl)
		assert.Equal(t, []string{"test:tester3"}, acl.Admin)
		assert.Equal(t, []string{"test2", "test:tester"}, acl.ReadWrite)
		assert.Equal(t, []string{"bob"}, acl.ReadOnly)
	})
	t.Run("a level that is absent grants nobody", func(t *testing.T) {
		// Synthetic: only one level set; no target showed this.
		acl, err := parseAccountACL(`{"read-only":["bob"]}`)
		require.NoError(t, err)
		require.NotNil(t, acl)
		assert.Empty(t, acl.Admin)
		assert.Empty(t, acl.ReadWrite)
		assert.Equal(t, []string{"bob"}, acl.ReadOnly)
	})
	t.Run("an empty object is a returned ACL without grants", func(t *testing.T) {
		// Synthetic: the value that clears an account ACL; no target showed this.
		acl, err := parseAccountACL(`{}`)
		require.NoError(t, err)
		require.NotNil(t, acl, "a returned header must not read as an absent one")
		assert.Empty(t, acl.Admin)
	})
	t.Run("an absent header is nil, not an empty ACL", func(t *testing.T) {
		// Synthetic: no header returned (not the account owner, or an auth
		// system without account ACLs); no target showed this.
		for _, raw := range []string{"", "   "} {
			acl, err := parseAccountACL(raw)
			require.NoError(t, err)
			assert.Nil(t, acl)
		}
	})
	t.Run("anything else is an error, never an empty ACL", func(t *testing.T) {
		// Synthetic: malformed and unexpected values; no target showed these.
		for _, raw := range []string{
			`not json`,
			`{"admin":["a"]`,                   // truncated
			`{"admin":"a"}`,                    // level is not a list
			`{"admin":[1]}`,                    // entry is not a string
			`["a"]`,                            // not an object
			`null`,                             // not an object
			`{"owner":["a"]}`,                  // a level this code cannot name
			`{"admin":["a"]} {"admin":["b"]}`,  // trailing data
			`{"admin":["a"]}, "read-only": []`, // trailing data
		} {
			acl, err := parseAccountACL(raw)
			require.Error(t, err, raw)
			assert.Nil(t, acl, raw)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err), raw)
		}
	})
}

func TestAccountACLFields(t *testing.T) {
	t.Run("absent header is null", func(t *testing.T) {
		// Synthetic: account that returned no X-Account-Access-Control; no target showed this.
		r := &mqlOpenstackObjectstorageAccount{}
		for name, tc := range map[string]struct {
			get   func() ([]any, error)
			state *plugin.State
		}{
			"adminAcl":     {r.adminAcl, &r.AdminAcl.State},
			"readWriteAcl": {r.readWriteAcl, &r.ReadWriteAcl.State},
			"readOnlyAcl":  {r.readOnlyAcl, &r.ReadOnlyAcl.State},
		} {
			got, err := tc.get()
			require.NoError(t, err, name)
			assert.Nil(t, got, name)
			assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, *tc.state, name)
		}
	})
	t.Run("each field reads its own level", func(t *testing.T) {
		// Synthetic: the documented header shape; no target showed this.
		r := &mqlOpenstackObjectstorageAccount{}
		r.accessControl = `{"admin":["a"],"read-write":["rw"],"read-only":[]}`
		admin, err := r.adminAcl()
		require.NoError(t, err)
		assert.Equal(t, []any{"a"}, admin)
		rw, err := r.readWriteAcl()
		require.NoError(t, err)
		assert.Equal(t, []any{"rw"}, rw)
		ro, err := r.readOnlyAcl()
		require.NoError(t, err)
		assert.Equal(t, []any{}, ro)
		assert.Zero(t, r.ReadOnlyAcl.State&plugin.StateIsNull, "a returned empty level is an empty list, not null")
	})
	t.Run("malformed header is an error", func(t *testing.T) {
		// Synthetic: a header that is not JSON; no target showed this.
		r := &mqlOpenstackObjectstorageAccount{}
		r.accessControl = `admin=a`
		_, err := r.readOnlyAcl()
		assert.Error(t, err)
	})
}

func TestContainerMetaValue(t *testing.T) {
	// Synthetic: header casing variants and blank values; no target showed these.
	meta := map[string]string{"Web-Index": " index.html ", "Empty": "  "}
	v, ok := containerMetaValue(meta, "web-index")
	assert.True(t, ok)
	assert.Equal(t, "index.html", v)
	_, ok = containerMetaValue(meta, "Empty")
	assert.False(t, ok, "a blank value reads as unset")
	_, ok = containerMetaValue(meta, "Web-Index-Other")
	assert.False(t, ok)
	_, ok = containerMetaValue(nil, "Web-Index")
	assert.False(t, ok)
}

func TestContainerWebListings(t *testing.T) {
	// Synthetic: the values Swift's config_true_value accepts, and ones it
	// does not; no target showed these.
	for _, v := range []string{"true", "TRUE", "True", "1", "yes", "on", "t", "y", "Y"} {
		assert.True(t, containerWebListings(map[string]string{"Web-Listings": v}), v)
	}
	for _, v := range []string{"false", "0", "no", "off", "enabled", "2", ""} {
		assert.False(t, containerWebListings(map[string]string{"Web-Listings": v}), v)
	}
	assert.False(t, containerWebListings(map[string]string{}))
	assert.False(t, containerWebListings(map[string]string{"Web-Listings-Css": "true"}), "the stylesheet key is a different setting")
}

func TestContainerCorsOrigins(t *testing.T) {
	// Synthetic: space-separated origins as the Swift CORS docs describe; no target showed these.
	assert.Equal(t, []string{"*"}, containerCorsOrigins(map[string]string{"Access-Control-Allow-Origin": "*"}))
	assert.Equal(t,
		[]string{"https://a.example.com", "https://b.example.com"},
		containerCorsOrigins(map[string]string{"access-control-allow-origin": "https://a.example.com   https://b.example.com"}))
	assert.Equal(t, []string{}, containerCorsOrigins(map[string]string{"Access-Control-Expose-Headers": "X-Foo"}))
	assert.Equal(t, []string{}, containerCorsOrigins(nil))
}

func TestContainerQuota(t *testing.T) {
	t.Run("set", func(t *testing.T) {
		// Synthetic: a quota as the container quotas middleware stores it; no target showed this.
		n, err := containerQuota(map[string]string{"Quota-Bytes": "1073741824", "Quota-Count": "0"}, "Quota-Bytes")
		require.NoError(t, err)
		require.NotNil(t, n)
		assert.Equal(t, int64(1073741824), *n)
	})
	t.Run("zero is a quota, not unset", func(t *testing.T) {
		// Synthetic: a quota of zero blocks every upload; no target showed this.
		n, err := containerQuota(map[string]string{"Quota-Count": "0"}, "Quota-Count")
		require.NoError(t, err)
		require.NotNil(t, n)
		assert.Equal(t, int64(0), *n)
	})
	t.Run("unset is nil", func(t *testing.T) {
		// Synthetic: container without the quota key; no target showed this.
		n, err := containerQuota(map[string]string{"Quota-Count": "5"}, "Quota-Bytes")
		require.NoError(t, err)
		assert.Nil(t, n)
	})
	t.Run("a value that is not a count is an error", func(t *testing.T) {
		// Synthetic: values stored on a cluster without the quotas middleware; no target showed these.
		for _, v := range []string{"10GB", "-1", "1.5", "unlimited"} {
			n, err := containerQuota(map[string]string{"Quota-Bytes": v}, "Quota-Bytes")
			require.Error(t, err, v)
			assert.Nil(t, n, v)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err), v)
		}
	})
}

// fetchedContainer builds a container whose header fetch already ran, so the
// field methods read the cached result and make no API call.
func fetchedContainer(h *containers.GetHeader, meta map[string]string, refused error) *mqlOpenstackObjectstorageContainer {
	r := &mqlOpenstackObjectstorageContainer{}
	r.headerFetched = true
	r.header = h
	r.headerMeta = meta
	r.headerRefused = refused
	return r
}

func TestContainerMetadataFields(t *testing.T) {
	t.Run("unreadable headers are an error, never false, empty or null", func(t *testing.T) {
		// Synthetic: HEAD on the container answered 403; no target showed this.
		refused := plugin.ClassifyHTTPStatus(
			gophercloud.ErrUnexpectedResponseCode{Actual: http.StatusForbidden}, http.StatusForbidden, nil)
		r := fetchedContainer(nil, map[string]string{}, refused)

		_, err := r.webListingsEnabled()
		assert.True(t, errors.Is(err, llx.ErrForbidden), "webListingsEnabled: %v", err)
		_, err = r.webIndex()
		assert.True(t, errors.Is(err, llx.ErrForbidden), "webIndex: %v", err)
		assert.Zero(t, r.WebIndex.State, "a refusal must not be recorded as a null")
		_, err = r.corsAllowedOrigins()
		assert.True(t, errors.Is(err, llx.ErrForbidden), "corsAllowedOrigins: %v", err)
		_, err = r.quotaBytes()
		assert.True(t, errors.Is(err, llx.ErrForbidden), "quotaBytes: %v", err)
		_, err = r.quotaObjectCount()
		assert.True(t, errors.Is(err, llx.ErrForbidden), "quotaObjectCount: %v", err)
	})
	t.Run("a missing header without a recorded refusal is still an error", func(t *testing.T) {
		// Synthetic: defensive path; no target showed this.
		r := fetchedContainer(nil, map[string]string{}, nil)
		_, err := r.webListingsEnabled()
		assert.Error(t, err)
	})
	t.Run("values set", func(t *testing.T) {
		// Synthetic: a static website container with CORS and quotas; no target showed this.
		r := fetchedContainer(&containers.GetHeader{}, map[string]string{
			"Web-Index":                   "index.html",
			"Web-Listings":                "true",
			"Access-Control-Allow-Origin": "*",
			"Quota-Bytes":                 "500",
			"Quota-Count":                 "7",
		}, nil)
		idx, err := r.webIndex()
		require.NoError(t, err)
		assert.Equal(t, "index.html", idx)
		listings, err := r.webListingsEnabled()
		require.NoError(t, err)
		assert.True(t, listings)
		origins, err := r.corsAllowedOrigins()
		require.NoError(t, err)
		assert.Equal(t, []any{"*"}, origins)
		qb, err := r.quotaBytes()
		require.NoError(t, err)
		assert.Equal(t, int64(500), qb)
		qc, err := r.quotaObjectCount()
		require.NoError(t, err)
		assert.Equal(t, int64(7), qc)
		assert.Zero(t, r.QuotaBytes.State&plugin.StateIsNull)
	})
	t.Run("values unset", func(t *testing.T) {
		// Synthetic: a readable container with no metadata; no target showed this.
		r := fetchedContainer(&containers.GetHeader{}, map[string]string{}, nil)
		_, err := r.webIndex()
		require.NoError(t, err)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.WebIndex.State)
		listings, err := r.webListingsEnabled()
		require.NoError(t, err)
		assert.False(t, listings)
		origins, err := r.corsAllowedOrigins()
		require.NoError(t, err)
		assert.Equal(t, []any{}, origins)
		_, err = r.quotaBytes()
		require.NoError(t, err)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.QuotaBytes.State)
		_, err = r.quotaObjectCount()
		require.NoError(t, err)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.QuotaObjectCount.State)
	})
}
