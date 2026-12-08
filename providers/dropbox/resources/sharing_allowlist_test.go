// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/team"
)

func decodeAllowlistPage(t *testing.T, body string) *team.SharingAllowlistListResponse {
	t.Helper()
	var res team.SharingAllowlistListResponse
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return &res
}

func TestFetchSharingAllowlist(t *testing.T) {
	t.Run("pages accumulate in order", func(t *testing.T) {
		// Synthetic: two pages in the API's JSON shape; no live team was read.
		first := decodeAllowlistPage(t, `{"domains":["a.example"],"emails":["x@a.example"],"cursor":"c1","has_more":true}`)
		second := decodeAllowlistPage(t, `{"domains":["b.example"],"emails":[],"cursor":"","has_more":false}`)
		var gotLimit uint32
		var gotCursor string
		domains, emails, err := fetchSharingAllowlist(
			func(arg *team.SharingAllowlistListArg) (*team.SharingAllowlistListResponse, error) {
				gotLimit = arg.Limit
				return first, nil
			},
			func(arg *team.SharingAllowlistListContinueArg) (*team.SharingAllowlistListResponse, error) {
				gotCursor = arg.Cursor
				return second, nil
			},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotLimit != 1000 {
			t.Errorf("limit = %d, want 1000", gotLimit)
		}
		if gotCursor != "c1" {
			t.Errorf("continue cursor = %q, want c1", gotCursor)
		}
		if !slices.Equal(domains, []string{"a.example", "b.example"}) {
			t.Errorf("domains = %v", domains)
		}
		if !slices.Equal(emails, []string{"x@a.example"}) {
			t.Errorf("emails = %v", emails)
		}
	})

	t.Run("empty list is empty, not nil", func(t *testing.T) {
		// Synthetic: a team with nothing approved; the API omits both lists.
		domains, emails, err := fetchSharingAllowlist(
			func(*team.SharingAllowlistListArg) (*team.SharingAllowlistListResponse, error) {
				return decodeAllowlistPage(t, `{"has_more":false}`), nil
			},
			func(*team.SharingAllowlistListContinueArg) (*team.SharingAllowlistListResponse, error) {
				t.Fatal("continue should not be called")
				return nil, nil
			},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if domains == nil || emails == nil || len(domains) != 0 || len(emails) != 0 {
			t.Errorf("got domains=%#v emails=%#v, want two empty non-nil slices", domains, emails)
		}
	})

	t.Run("stuck cursor stops with an error", func(t *testing.T) {
		// Synthetic: the continuation keeps returning the cursor it was given.
		calls := 0
		_, _, err := fetchSharingAllowlist(
			func(*team.SharingAllowlistListArg) (*team.SharingAllowlistListResponse, error) {
				return &team.SharingAllowlistListResponse{Cursor: "c1", HasMore: true}, nil
			},
			func(*team.SharingAllowlistListContinueArg) (*team.SharingAllowlistListResponse, error) {
				calls++
				if calls > 5 {
					t.Fatal("pagination did not stop on a stuck cursor")
				}
				return &team.SharingAllowlistListResponse{Cursor: "c1", HasMore: true}, nil
			},
		)
		if err == nil {
			t.Fatal("want an error for a stuck cursor")
		}
	})

	t.Run("continuation error propagates", func(t *testing.T) {
		// Synthetic: second page fails.
		sentinel := errors.New("boom")
		_, _, err := fetchSharingAllowlist(
			func(*team.SharingAllowlistListArg) (*team.SharingAllowlistListResponse, error) {
				return &team.SharingAllowlistListResponse{Domains: []string{"a.example"}, Cursor: "c1", HasMore: true}, nil
			},
			func(*team.SharingAllowlistListContinueArg) (*team.SharingAllowlistListResponse, error) {
				return nil, sentinel
			},
		)
		if !errors.Is(err, sentinel) {
			t.Errorf("err = %v, want %v", err, sentinel)
		}
	})
}
