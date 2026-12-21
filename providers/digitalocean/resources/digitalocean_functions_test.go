// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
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
