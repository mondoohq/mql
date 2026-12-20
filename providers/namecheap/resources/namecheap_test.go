// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/namecheap/connection"
)

// testServer serves a fixed XML body per Namecheap command.
func testServer(t *testing.T, byCommand map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := byCommand[r.URL.Query().Get("Command")]
		if !ok {
			t.Errorf("unexpected command %q", r.URL.Query().Get("Command"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testConn(t *testing.T, srv *httptest.Server) *connection.NamecheapConnection {
	t.Helper()
	for _, e := range []string{connection.EnvAPIUser, connection.EnvAPIKey, connection.EnvUsername, connection.EnvClientIP, connection.EnvSandbox} {
		t.Setenv(e, "")
	}
	conn, err := connection.NewNamecheapConnection(1, &inventory.Asset{}, &inventory.Config{
		Credentials: []*vault.Credential{vault.NewPasswordCredential("apiuser", "key")},
		Options:     map[string]string{connection.OptionBaseURL: srv.URL, connection.OptionClientIP: "203.0.113.7"},
	})
	require.NoError(t, err)
	conn.SetSleep(func(time.Duration) {})
	return conn
}

func TestParseDate(t *testing.T) {
	// Synthetic: the formats listed in the date-format table of
	// https://github.com/namecheap/go-namecheap-sdk/blob/master/docs/namecheap-api-v2.md
	// (zero-padded MM/DD/YYYY, non-padded M/D/YYYY, ISO without zone with
	// year 1 for "never"); no target showed this.
	got := parseDate("06/02/2022")
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2022, 6, 2, 0, 0, 0, 0, time.UTC), *got)

	got = parseDate("1/20/2014")
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2014, 1, 20, 0, 0, 0, 0, time.UTC), *got)

	got = parseDate("2027-03-04T10:00:00")
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2027, 3, 4, 10, 0, 0, 0, time.UTC), *got)

	assert.Nil(t, parseDate("0001-01-01T00:00:00"), "year 1 means never, so null")
	assert.Nil(t, parseDate(""))
	assert.Nil(t, parseDate("   "))
	assert.Nil(t, parseDate("02/30/2022"), "an impossible date is null, not a rolled-over date")
}

func TestParseBool(t *testing.T) {
	require.NotNil(t, parseBool("True"))
	assert.True(t, *parseBool("True"))
	assert.True(t, *parseBool("true"))
	assert.False(t, *parseBool("false"))
	assert.Nil(t, parseBool(""), "absent is null, not false")
	assert.Nil(t, parseBool("NotAlloted"))
}

func TestIntData(t *testing.T) {
	assert.Equal(t, int64(677625), intData("677625").Value)
	assert.Equal(t, int64(-1), intData(" -1 ").Value)
	assert.Equal(t, llx.NilData, intData(""))
	assert.Equal(t, llx.NilData, intData("abc"))
}

func TestWalkPages(t *testing.T) {
	page := func(n int) []int {
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out
	}

	t.Run("stops at the total even when the server caps the page size", func(t *testing.T) {
		var asked []int
		all, err := walkPages("x", func(p int) ([]int, paging, error) {
			asked = append(asked, p)
			// The server answers 20 per page whatever is asked for.
			n := 20
			if p == 3 {
				n = 5
			}
			return page(n), paging{TotalItems: 45, CurrentPage: p, PageSize: 20}, nil
		})
		require.NoError(t, err)
		assert.Len(t, all, 45)
		assert.Equal(t, []int{1, 2, 3}, asked)
	})

	t.Run("without a total a short page is the last", func(t *testing.T) {
		calls := 0
		all, err := walkPages("x", func(p int) ([]int, paging, error) {
			calls++
			if p == 1 {
				return page(pageSize), paging{}, nil
			}
			return page(3), paging{}, nil
		})
		require.NoError(t, err)
		assert.Len(t, all, pageSize+3)
		assert.Equal(t, 2, calls)
	})

	t.Run("an empty page ends the walk even when the total says more", func(t *testing.T) {
		all, err := walkPages("x", func(p int) ([]int, paging, error) {
			if p == 1 {
				return page(10), paging{TotalItems: 50, CurrentPage: 1}, nil
			}
			return nil, paging{TotalItems: 50, CurrentPage: p}, nil
		})
		require.NoError(t, err)
		assert.Len(t, all, 10)
	})

	t.Run("a server that ignores Page is an error, not a loop", func(t *testing.T) {
		_, err := walkPages("x", func(p int) ([]int, paging, error) {
			return page(pageSize), paging{TotalItems: 500, CurrentPage: 1}, nil
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "page 1 when page 2")
	})

	t.Run("a fetch error is returned", func(t *testing.T) {
		boom := errors.New("boom")
		_, err := walkPages("x", func(p int) ([]int, paging, error) { return nil, paging{}, boom })
		assert.ErrorIs(t, err, boom)
	})
}

func TestCachedFetchesOnce(t *testing.T) {
	var c cached[int]
	calls := 0
	f := func() (*int, error) { calls++; v := 7; return &v, nil }
	v1, _ := c.get(f)
	v2, _ := c.get(f)
	assert.Equal(t, 7, *v1)
	assert.Same(t, v1, v2)
	assert.Equal(t, 1, calls)
}
