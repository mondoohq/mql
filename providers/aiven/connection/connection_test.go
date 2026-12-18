// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net"
	"testing"

	aiven "github.com/aiven/go-client-codegen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestClassify(t *testing.T) {
	// Synthetic: error statuses per https://api.aiven.io/doc/#section/Responses/Failed-responses
	forbidden := Classify(aiven.Error{Status: 403, Message: "Forbidden"}, "organization:users:write")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(forbidden))
	var lerr *llx.Error
	require.ErrorAs(t, forbidden, &lerr)
	assert.Equal(t, []string{"organization:users:write"}, lerr.Permissions)

	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(Classify(aiven.Error{Status: 401})))

	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(Classify(aiven.Error{Status: 429})))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(Classify(aiven.Error{Status: 503})))

	// Anything else stays unclassified, including a 404 and a transport error.
	notFound := aiven.Error{Status: 404}
	assert.Equal(t, error(notFound), Classify(notFound))
	transport := errors.New("connection refused")
	assert.Equal(t, transport, Classify(transport))
	assert.False(t, IsRefused(transport))
	assert.NoError(t, Classify(nil))
}

// Synthetic: a fetch counted across callers, and a failing fetch; no live
// account showed this.
func TestCachedFetchesOnceAndKeepsLastingErrors(t *testing.T) {
	c := NewTestConnection(nil)
	calls := 0
	for range 3 {
		v, err := Cached(c, "k", func() (int, error) { calls++; return 42, nil })
		require.NoError(t, err)
		assert.Equal(t, 42, v)
	}
	assert.Equal(t, 1, calls)

	errCalls := 0
	for range 2 {
		_, err := Cached(c, "bad", func() (int, error) { errCalls++; return 0, errors.New("boom") })
		assert.EqualError(t, err, "boom")
	}
	assert.Equal(t, 1, errCalls)
}

// Synthetic: a fetch that is rate limited once, then succeeds; no live account
// showed this.
func TestCachedDropsTransientErrors(t *testing.T) {
	c := NewTestConnection(nil)
	calls := 0
	fetch := func() (int, error) {
		calls++
		if calls == 1 {
			return 0, Classify(aiven.Error{Status: 503})
		}
		return 7, nil
	}
	_, err := Cached(c, "k", fetch)
	require.Error(t, err)
	v, err := Cached(c, "k", fetch)
	require.NoError(t, err)
	assert.Equal(t, 7, v)
	_, _ = Cached(c, "k", fetch)
	assert.Equal(t, 2, calls)

	// A refusal stays cached.
	refusals := 0
	for range 2 {
		_, err := Cached(c, "denied", func() (int, error) { refusals++; return 0, Classify(aiven.Error{Status: 403}) })
		require.Error(t, err)
	}
	assert.Equal(t, 1, refusals)
}

// Synthetic: transient and lasting failures; no live account showed this.
func TestIsTransient(t *testing.T) {
	assert.True(t, IsTransient(Classify(aiven.Error{Status: 429})))
	assert.True(t, IsTransient(aiven.Error{Status: 502}))
	assert.True(t, IsTransient(context.DeadlineExceeded))
	assert.True(t, IsTransient(&net.OpError{Op: "dial", Err: errors.New("connection refused")}))
	assert.False(t, IsTransient(Classify(aiven.Error{Status: 403})))
	assert.False(t, IsTransient(aiven.Error{Status: 404}))
	assert.False(t, IsTransient(errors.New("boom")))
	assert.False(t, IsTransient(nil))
}

// Synthetic: connection configs with and without a token; no live account
// showed this.
func TestNewConnectionNeedsToken(t *testing.T) {
	t.Setenv("AIVEN_TOKEN", "")
	_, err := NewAivenConnection(1, &inventory.Asset{}, &inventory.Config{})
	assert.ErrorContains(t, err, "AIVEN_TOKEN")

	conf := &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("", "tok")}}
	conn, err := NewAivenConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.NotNil(t, conn.Client())
}
