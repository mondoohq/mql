// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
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

// Synthetic: one configuration list per case; the values follow the parameters
// MySQL flexible servers report.
func TestListedServerParameter(t *testing.T) {
	parameter := func(name string, value plugin.TValue[string]) any {
		return &mqlAzureSubscriptionSqlServiceConfiguration{
			Name:  plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
			Value: value,
		}
	}
	list := plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{
		parameter("tls_version", plugin.TValue[string]{Data: "TLSv1.2", State: plugin.StateIsSet}),
		parameter("require_secure_transport", plugin.TValue[string]{Data: "OFF", State: plugin.StateIsSet}),
		parameter("init_connect", plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}),
	}}

	value, ok := listedServerParameter(&list, "require_secure_transport")
	require.True(t, ok)
	assert.Equal(t, "OFF", *value)

	value, ok = listedServerParameter(&list, "init_connect")
	assert.True(t, ok)
	assert.Nil(t, value, "a parameter without a value is null, not empty")

	// The server is asked in each of these cases. Answering would report the
	// default of a setting that nobody read.
	_, ok = listedServerParameter(&list, "ssl_min_protocol_version")
	assert.False(t, ok, "a parameter the list does not name")
	_, ok = listedServerParameter(&plugin.TValue[[]any]{}, "tls_version")
	assert.False(t, ok, "a list that was not read")
	list.Error = errors.New("refused")
	_, ok = listedServerParameter(&list, "tls_version")
	assert.False(t, ok, "a list that failed")
}
