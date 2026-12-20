// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	heroku "github.com/heroku/heroku-go/v6"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestNewHerokuConnectionAPIKey(t *testing.T) {
	t.Setenv(APIKeyEnvVar, "")

	_, err := NewHerokuConnection(1, &inventory.Asset{}, &inventory.Config{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), APIKeyEnvVar)

	conf := &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("", "from-flag")}}
	assert.Equal(t, "from-flag", apiKeyFromConfig(conf))
	_, err = NewHerokuConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)

	t.Setenv(APIKeyEnvVar, "from-env")
	_, err = NewHerokuConnection(1, &inventory.Asset{}, &inventory.Config{})
	require.NoError(t, err)
}

// Synthetic: a transient failure of the account read is not kept; a rejected
// key is.
func TestAccountKeepsOnlyLastingFailures(t *testing.T) {
	var calls int32
	status := http.StatusServiceUnavailable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		if status != http.StatusOK {
			w.WriteHeader(status)
			fmt.Fprint(w, `{"id":"err","message":"failed"}`)
			return
		}
		fmt.Fprint(w, `{"id":"acc-1","email":"a@example.com"}`)
	}))
	defer srv.Close()

	conn := NewHerokuConnectionWithClient(1, &inventory.Asset{}, &inventory.Config{}, NewService(srv.URL, "k", nil))
	_, err := conn.Account(context.Background())
	require.Error(t, err)
	assert.Equal(t, int32(3), atomic.LoadInt32(&calls)) // one try, two retries

	status = http.StatusOK
	acc, err := conn.Account(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "acc-1", acc.ID)

	conn = NewHerokuConnectionWithClient(1, &inventory.Asset{}, &inventory.Config{}, NewService(srv.URL, "k", nil))
	status = http.StatusUnauthorized
	_, err = conn.Account(context.Background())
	require.Error(t, err)
	before := atomic.LoadInt32(&calls)
	status = http.StatusOK
	_, err = conn.Account(context.Background())
	require.Error(t, err)
	assert.Equal(t, before, atomic.LoadInt32(&calls))
}

// Synthetic: misses and refusals are remembered, transient failures are not.
func TestRememberMiss(t *testing.T) {
	conn := &HerokuConnection{}
	_, ok := conn.Miss("heroku.app\x00x")
	assert.False(t, ok)

	conn.RememberMiss("heroku.app\x00x", nil)
	err, ok := conn.Miss("heroku.app\x00x")
	assert.True(t, ok)
	assert.NoError(t, err)

	forbidden := Classify(heroku.Error{StatusCode: http.StatusForbidden})
	conn.RememberMiss("heroku.team\x00t", forbidden)
	err, ok = conn.Miss("heroku.team\x00t")
	assert.True(t, ok)
	assert.Equal(t, forbidden, err)

	conn.RememberMiss("heroku.space\x00s", Classify(heroku.Error{StatusCode: http.StatusTooManyRequests}))
	_, ok = conn.Miss("heroku.space\x00s")
	assert.False(t, ok)
	conn.RememberMiss("heroku.space\x00s", errors.New("dial tcp: connection refused"))
	_, ok = conn.Miss("heroku.space\x00s")
	assert.False(t, ok)
}
