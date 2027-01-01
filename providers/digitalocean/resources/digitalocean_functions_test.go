// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

func TestOwTruthy(t *testing.T) {
	tests := []struct {
		name  string
		value any
		want  bool
	}{
		{"bool true", true, true},
		{"bool false", false, false},
		{"string true", "true", true},
		{"string false", "false", false},
		{"string no", "no", false},
		{"string raw (web action)", "raw", true},
		{"string auth token", "some-token", true},
		{"empty string", "", false},
		{"nil", nil, false},
		{"other type defaults true", 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, owTruthy(tt.value))
		})
	}
}

func TestOwAnnotation(t *testing.T) {
	anns := []owKeyValue{
		{Key: "exec", Value: "nodejs:18"},
		{Key: "web-export", Value: true},
	}

	t.Run("found returns value and true", func(t *testing.T) {
		v, ok := owAnnotation(anns, "exec")
		assert.True(t, ok)
		assert.Equal(t, "nodejs:18", v)
	})

	t.Run("missing returns false", func(t *testing.T) {
		_, ok := owAnnotation(anns, "require-whisk-auth")
		assert.False(t, ok)
	})

	t.Run("empty annotations", func(t *testing.T) {
		_, ok := owAnnotation(nil, "exec")
		assert.False(t, ok)
	})
}

func TestOwString(t *testing.T) {
	assert.Equal(t, "nodejs:18", owString("nodejs:18"))
	assert.Equal(t, "", owString(42))
	assert.Equal(t, "", owString(nil))
	assert.Equal(t, "", owString(true))
}

// Synthetic: key matching by ID; no target showed these cases.
func TestSelectFunctionsAccessKey(t *testing.T) {
	configured := map[string]string{"dof_v1_a": "secret-a", "dof_v1_b": "secret-b"}

	t.Run("no keys configured explains what is needed", func(t *testing.T) {
		_, _, err := selectFunctionsAccessKey("fn-1", nil, []string{"dof_v1_a"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "fn-1")
		assert.Contains(t, err.Error(), connection.FunctionsAccessKeysEnv)
		assert.True(t, errors.Is(err, llx.ErrUnauthenticated))
	})

	t.Run("picks the key that belongs to the namespace", func(t *testing.T) {
		id, secret, err := selectFunctionsAccessKey("fn-1", configured, []string{"dof_v1_other", "dof_v1_b"})
		require.NoError(t, err)
		assert.Equal(t, "dof_v1_b", id)
		assert.Equal(t, "secret-b", secret)
	})

	t.Run("no configured key belongs to the namespace", func(t *testing.T) {
		_, _, err := selectFunctionsAccessKey("fn-1", configured, []string{"dof_v1_other"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "none of the keys")
		assert.True(t, errors.Is(err, llx.ErrUnauthenticated))
	})

	t.Run("namespace without keys", func(t *testing.T) {
		_, _, err := selectFunctionsAccessKey("fn-1", configured, []string{})
		require.Error(t, err)
	})

	t.Run("unlisted namespace keys fall back to a single configured key", func(t *testing.T) {
		id, secret, err := selectFunctionsAccessKey("fn-1", map[string]string{"dof_v1_a": "secret-a"}, nil)
		require.NoError(t, err)
		assert.Equal(t, "dof_v1_a", id)
		assert.Equal(t, "secret-a", secret)
	})

	t.Run("unlisted namespace keys with several configured is ambiguous", func(t *testing.T) {
		_, _, err := selectFunctionsAccessKey("fn-1", configured, nil)
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err), "unsure is unclassified")
	})
}

func TestOpenWhiskActionUrl(t *testing.T) {
	// Synthetic: OpenWhisk addresses an action in a package as
	// <package>/<action>; no namespace was read.
	assert.Equal(t, "https://faas.example/api/v1/namespaces/fn-1/actions/hello?code=false",
		openWhiskActionUrl("https://faas.example/", "fn-1", "", "hello"))
	assert.Equal(t, "https://faas.example/api/v1/namespaces/fn-1/actions/billing/charge?code=false",
		openWhiskActionUrl("https://faas.example", "fn-1", "billing", "charge"))
	assert.Equal(t, "https://faas.example/api/v1/namespaces/fn-1/actions/a%2Fb?code=false",
		openWhiskActionUrl("https://faas.example", "fn-1", "", "a/b"), "a name must not add a path segment")
}

func TestSplitOwParameterNames(t *testing.T) {
	// Synthetic: parameters in the OpenWhisk shape, where init marks an
	// environment variable; no action was read.
	params, env := splitOwParameterNames([]owParameter{
		{Key: "region"},
		{Key: "DATABASE_URL", Init: true},
		{Key: "apiToken"},
		{Key: "API_KEY", Init: true},
		{Key: ""},
	})
	assert.Equal(t, []any{"apiToken", "region"}, params)
	assert.Equal(t, []any{"API_KEY", "DATABASE_URL"}, env)

	// Synthetic: an action without parameters reads as two empty lists, since
	// it was read and has none.
	params, env = splitOwParameterNames(nil)
	assert.Equal(t, []any{}, params)
	assert.Equal(t, []any{}, env)
}

func TestGetOpenWhiskActionParameters(t *testing.T) {
	// Synthetic: a single-action answer in the OpenWhisk shape, with values
	// that stand in for credentials; no action was read.
	const body = `{"namespace":"fn-1/billing","name":"charge","parameters":[` +
		`{"key":"stripeKey","value":"sk_not-a-real-secret"},` +
		`{"key":"DATABASE_URL","value":"postgres://u:not-a-real-password@db","init":true},` +
		`{"key":"retries","value":3}]}`

	t.Run("names are read, with the access key as basic auth", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/api/v1/namespaces/fn-1/actions/billing/charge", r.URL.Path)
			assert.Equal(t, "false", r.URL.Query().Get("code"))
			u, p, ok := r.BasicAuth()
			assert.True(t, ok)
			assert.Equal(t, "dof_v1_key", u)
			assert.Equal(t, "secret-1", p)
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()

		got, err := getOpenWhiskActionParameters(context.Background(), srv.URL, "fn-1", "billing", "charge", "dof_v1_key", "secret-1")
		require.NoError(t, err)
		assert.Equal(t, []owParameter{{Key: "stripeKey"}, {Key: "DATABASE_URL", Init: true}, {Key: "retries"}}, got)
	})

	for _, tc := range []struct {
		name   string
		status int
		kind   error
	}{
		// Synthetic: the statuses the namespace API host gives for a rejected
		// key, a key without access, and a deleted action.
		{"rejected key", http.StatusUnauthorized, llx.ErrUnauthenticated},
		{"key without access", http.StatusForbidden, llx.ErrForbidden},
		{"action gone", http.StatusNotFound, llx.ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, `{"error":"refused"}`, tc.status)
			}))
			defer srv.Close()

			_, err := getOpenWhiskActionParameters(context.Background(), srv.URL, "fn-1", "", "charge", "dof_v1_key", "s")
			require.Error(t, err)
			assert.True(t, errors.Is(err, tc.kind), "got %v", err)
			assert.Contains(t, err.Error(), "charge")
		})
	}

	t.Run("server error is not classified", func(t *testing.T) {
		// Synthetic: no target showed this.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer srv.Close()

		_, err := getOpenWhiskActionParameters(context.Background(), srv.URL, "fn-1", "", "charge", "k", "s")
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err), "a 500 gives the user nothing to do")
		assert.Contains(t, err.Error(), "500")
	})

	t.Run("an answer that does not parse never quotes the values", func(t *testing.T) {
		// Synthetic: a truncated answer; no target showed this.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"parameters":[{"key":"stripeKey","value":"sk_not-a-real-secret"`))
		}))
		defer srv.Close()

		_, err := getOpenWhiskActionParameters(context.Background(), srv.URL, "fn-1", "", "charge", "k", "s")
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrMalformedData))
		assert.NotContains(t, err.Error(), "sk_not-a-real-secret")
	})
}
