// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from the documented GET /extensions example.
func TestExtensions(t *testing.T) {
	r, _ := testRuntime(t, defaultRoutes(t))
	list := r.GetExtensions()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	e := list.Data[0].(*mqlPagerdutyExtension)
	assert.Equal(t, "PPGPXHO", e.Id.Data)
	assert.Equal(t, "My Webhook", e.Name.Data)
	assert.Equal(t, "Generic Webhook", e.SchemaName.Data)
	assert.Equal(t, "https", e.EndpointUrlScheme.Data)
	assert.Equal(t, "example.com", e.EndpointUrlHost.Data)
	assert.False(t, e.TemporarilyDisabled.Data)
	services := e.GetServices()
	require.NoError(t, services.Error)
	require.Len(t, services.Data, 1)
	assert.Equal(t, "PIJ90N7", services.Data[0].(*mqlPagerdutyService).Id.Data)
}

// Synthetic: an extension whose endpoint URL carries a token in its path and
// query and whose config holds a credential; no account showed this. Only the
// scheme and the host are kept.
func TestExtensionNeverKeepsEndpointSecrets(t *testing.T) {
	routes := defaultRoutes(t)
	routes["/extensions"] = []byte(`{"extensions":[{"id":"PEXT001","name":"Chat","endpoint_url":"http://hooks.example.com/services/T000/B000/XXXXSECRETXXXX?token=SECRET2","config":{"api_key":"SECRET3"},"temporarily_disabled":true,"extension_objects":[]}],"more":false}`)
	r, _ := testRuntime(t, routes)
	list := r.GetExtensions()
	require.NoError(t, list.Error)
	e := list.Data[0].(*mqlPagerdutyExtension)
	assert.Equal(t, "http", e.EndpointUrlScheme.Data)
	assert.Equal(t, "hooks.example.com", e.EndpointUrlHost.Data)
	assert.True(t, e.TemporarilyDisabled.Data)
	assert.True(t, e.SchemaName.IsNull())
	assert.True(t, e.HtmlUrl.IsNull())
}

// Synthetic: an extension record without temporarily_disabled; no account
// showed this. The field reads null, not false.
func TestExtensionAbsentDisabledIsNull(t *testing.T) {
	routes := defaultRoutes(t)
	routes["/extensions"] = []byte(`{"extensions":[{"id":"PEXT002","name":"Bare","extension_objects":[]}],"more":false}`)
	r, _ := testRuntime(t, routes)
	list := r.GetExtensions()
	require.NoError(t, list.Error)
	e := list.Data[0].(*mqlPagerdutyExtension)
	assert.True(t, e.TemporarilyDisabled.IsNull())
}
