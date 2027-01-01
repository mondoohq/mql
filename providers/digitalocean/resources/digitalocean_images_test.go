// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestFunctionNamespaceID(t *testing.T) {
	// Measured: GET /v2/functions/namespaces, 2026-12-30, returns "uuid": ""
	// for every namespace; only the single-namespace read fills it in. Two
	// listed namespaces must not share a cache id.
	ns := func(name string) *mqlDigitaloceanFunctionNamespace {
		return &mqlDigitaloceanFunctionNamespace{
			Uuid:      plugin.TValue[string]{Data: "", State: plugin.StateIsSet},
			Namespace: plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
		}
	}
	a, err := ns("fn-11111111-aaaa").id()
	require.NoError(t, err)
	b, err := ns("fn-22222222-bbbb").id()
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
	assert.Equal(t, "digitalocean.function.namespace/fn-11111111-aaaa", a)
}
