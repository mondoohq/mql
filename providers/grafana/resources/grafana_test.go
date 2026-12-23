// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: bodies as pkg/api/http_server.go of Grafana writes them.
func TestVersion(t *testing.T) {
	srv := statusServer(t, http.StatusOK, `{"database":"ok","version":"13.4.0","commit":"abc"}`)
	g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
	v := g.GetVersion()
	require.NoError(t, v.Error)
	assert.Equal(t, "13.4.0", v.Data)

	srv = statusServer(t, http.StatusOK, `{"database":"ok"}`)
	g = &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
	v = g.GetVersion()
	require.NoError(t, v.Error)
	assert.True(t, v.IsNull(), "a server that hides its version")

	srv = statusServer(t, http.StatusNotFound, `{}`)
	g = &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
	assert.Error(t, g.GetVersion().Error)
}
