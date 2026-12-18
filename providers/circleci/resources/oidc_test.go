// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/circleci/connection"
)

// Synthetic: claims shaped like CircleCI's ClaimResponse schema
// (https://circleci.com/docs/api/v2/); no target was read.

func TestOIDCAudienceValue(t *testing.T) {
	var field plugin.TValue[[]any]
	got := oidcAudienceValue(&connection.OIDCClaims{Audience: []string{"a", "b"}}, &field)
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("expected [a b], got %v", got)
	}
	if field.State&plugin.StateIsNull != 0 {
		t.Fatal("a configured audience must not read as null")
	}

	// no custom audience: null, not an empty list
	field = plugin.TValue[[]any]{}
	if got := oidcAudienceValue(&connection.OIDCClaims{}, &field); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	if field.State&plugin.StateIsNull == 0 {
		t.Fatal("an absent audience must read as null")
	}

	// a project with no organization to address the request through
	field = plugin.TValue[[]any]{}
	oidcAudienceValue(nil, &field)
	if field.State&plugin.StateIsNull == 0 {
		t.Fatal("missing claims must read as null")
	}
}

func TestOIDCTTLValue(t *testing.T) {
	var field plugin.TValue[string]
	if got := oidcTTLValue(&connection.OIDCClaims{TTL: "1h"}, &field); got != "1h" {
		t.Fatalf("expected 1h, got %q", got)
	}
	if field.State&plugin.StateIsNull != 0 {
		t.Fatal("a configured ttl must not read as null")
	}

	field = plugin.TValue[string]{}
	oidcTTLValue(&connection.OIDCClaims{}, &field)
	if field.State&plugin.StateIsNull == 0 {
		t.Fatal("an absent ttl must read as null")
	}
}

// TestOIDCClaimsCacheFetchesOnce pins that audience and ttl share one request,
// and that a refusal is memoized too rather than retried per accessor.
func TestOIDCClaimsCacheFetchesOnce(t *testing.T) {
	var c oidcClaimsCache
	calls := 0
	refused := errors.New("forbidden")
	fetch := func() (*connection.OIDCClaims, error) {
		calls++
		return nil, refused
	}
	for range 3 {
		if _, err := c.get(fetch); !errors.Is(err, refused) {
			t.Fatalf("expected the fetch error, got %v", err)
		}
	}
	if calls != 1 {
		t.Fatalf("expected one fetch, got %d", calls)
	}
}
