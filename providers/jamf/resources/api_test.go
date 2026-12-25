// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"testing"

	"github.com/deploymenttheory/go-api-http-client/response"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestClassifyError(t *testing.T) {
	// Synthetic: one status per kind.
	for code, want := range map[int]error{
		401: llx.ErrUnauthenticated,
		403: llx.ErrForbidden,
		404: llx.ErrNotFound,
		429: llx.ErrTooManyRequests,
		500: llx.ErrTargetUnavailable,
	} {
		err := fmt.Errorf("wrapped: %w", &response.APIError{StatusCode: code})
		assert.ErrorIs(t, classifyError(err, "Read Accounts"), want, "status %d", code)
	}

	// Synthetic: a refusal names the privilege the API client lacks.
	var classified *llx.Error
	require.ErrorAs(t, classifyError(&response.APIError{StatusCode: 403}, "Read Accounts"), &classified)
	assert.Equal(t, []string{"Read Accounts"}, classified.Permissions)

	// Synthetic: a missing list endpoint is a server version without it.
	assert.ErrorIs(t, classifyListError(&response.APIError{StatusCode: 404}, ""), llx.ErrNotApplicable)
	assert.ErrorIs(t, classifyListError(&response.APIError{StatusCode: 403}, ""), llx.ErrForbidden)

	// Synthetic: no status, no kind.
	plain := errors.New("connection refused")
	assert.Equal(t, plain, classifyError(plain, ""))
	assert.NoError(t, classifyError(nil, ""))
}

func TestListPages(t *testing.T) {
	type item struct {
		ID jamfID `json:"id"`
	}
	key := func(i item) string { return string(i.ID) }
	// serve answers request N with bodies[N], and an empty page after the last.
	serve := func(bodies ...string) (getter, *[]string) {
		var pages []string
		return func(endpoint string, out any) error {
			u, err := url.Parse(endpoint)
			require.NoError(t, err)
			require.Equal(t, "/api/v1/things", u.Path)
			n := len(pages)
			require.Less(t, n, 10, "pagination did not stop")
			pages = append(pages, u.Query().Get("page"))
			body := `{"totalCount":0,"results":[]}`
			if n < len(bodies) {
				body = bodies[n]
			}
			return json.Unmarshal([]byte(body), out)
		}, &pages
	}

	// Synthetic: two pages; id 2 shifts onto the second one mid-walk.
	get, pages := serve(
		`{"totalCount":4,"results":[{"id":"1"},{"id":"2"}]}`,
		`{"totalCount":4,"results":[{"id":2},{"id":3}]}`,
	)
	got, err := listPages(get, "/api/v1/things", "", key)
	require.NoError(t, err)
	assert.Equal(t, []item{{"1"}, {"2"}, {"3"}}, got)
	assert.Equal(t, []string{"0", "1"}, *pages)

	// Synthetic: records deleted during the walk leave the total unreachable;
	// the empty page ends it.
	get, pages = serve(`{"totalCount":9,"results":[{"id":"1"}]}`)
	got, err = listPages(get, "/api/v1/things", "", key)
	require.NoError(t, err)
	assert.Equal(t, []item{{"1"}}, got)
	assert.Len(t, *pages, 2)

	// Synthetic: a server that ignores the page number.
	same := `{"totalCount":9,"results":[{"id":"1"}]}`
	get, _ = serve(same, same, same)
	_, err = listPages(get, "/api/v1/things", "", key)
	assert.ErrorContains(t, err, "not advancing")

	// Synthetic: a refusal is an error, not an empty list.
	got, err = listPages(func(string, any) error { return &response.APIError{StatusCode: 403} }, "/api/v1/things", "Read Things", key)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.Nil(t, got)
}

func TestJamfID(t *testing.T) {
	// Synthetic: accounts send site and directory ids as numbers, account
	// groups as strings, and -1 or an absent id means there is none.
	tests := []struct {
		in    string
		want  jamfID
		id    int64
		isRef bool
	}{
		{`{"id":7}`, "7", 7, true},
		{`{"id":"7"}`, "7", 7, true},
		{`{"id":-1}`, "-1", -1, false},
		{`{"id":"-1"}`, "-1", -1, false},
		{`{"id":null}`, "", 0, false},
		{`{}`, "", 0, false},
	}
	for _, tt := range tests {
		var got struct {
			ID jamfID `json:"id"`
		}
		require.NoError(t, json.Unmarshal([]byte(tt.in), &got), tt.in)
		assert.Equal(t, tt.want, got.ID, tt.in)
		id, ok := got.ID.ref()
		assert.Equal(t, tt.id, id, tt.in)
		assert.Equal(t, tt.isRef, ok, tt.in)
	}
	var id jamfID
	assert.Error(t, json.Unmarshal([]byte(`{"a":1}`), &id))
}
