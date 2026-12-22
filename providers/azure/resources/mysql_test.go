// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: tls_version values in the comma-separated form MySQL documents; no
// flexible server was available to measure.
func TestMysqlTlsVersions(t *testing.T) {
	read := func(value *string, err error) (plugin.TValue[[]any], []any, error) {
		var field plugin.TValue[[]any]
		got, gotErr := mysqlTlsVersions(&field, value, err)
		return field, got, gotErr
	}

	for value, want := range map[string][]any{
		"TLSv1.2":           {"TLSv1.2"},
		"TLSv1.2,TLSv1.3":   {"TLSv1.2", "TLSv1.3"},
		" TLSv1 , TLSv1.1 ": {"TLSv1", "TLSv1.1"},
	} {
		_, got, err := read(new(value), nil)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}

	for name, value := range map[string]*string{"unreported": nil, "blank": new(" ")} {
		field, got, err := read(value, nil)
		require.NoError(t, err, name)
		assert.Nil(t, got, name)
		assert.True(t, field.IsNull(), name)
	}

	denied := armError(http.StatusForbidden, `{"error":{"code":"AuthorizationFailed","message":"no access"}}`)
	setStructuredErrors(t, false)
	field, _, err := read(nil, denied)
	require.NoError(t, err)
	assert.True(t, field.IsNull())

	setStructuredErrors(t, true)
	_, _, err = read(nil, denied)
	assert.ErrorIs(t, err, llx.ErrForbidden)

	_, _, err = read(nil, armError(http.StatusTooManyRequests, `{"error":{"code":"TooManyRequests","message":"slow down"}}`))
	assert.Error(t, err)
	assert.NotErrorIs(t, err, llx.ErrForbidden)
}
