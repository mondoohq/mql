// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aiven/connection"
)

// Synthetic: the documented shapes of UserInfo, UserOrganizationsList and
// ProjectList (https://api.aiven.io/doc/); no live account showed this.
func TestConnectDiscoversAndSharesCache(t *testing.T) {
	var projectReads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/me":
			_, _ = w.Write([]byte(`{"user":{"user_id":"u1"}}`))
		case "/v1/organizations":
			_, _ = w.Write([]byte(`{"organizations":[]}`))
		case "/v1/project":
			projectReads.Add(1)
			_, _ = w.Write([]byte(`{"projects":[{"project_name":"prod"}]}`))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	s := Init()
	cli, err := s.ParseCLI(&plugin.ParseCLIReq{Connector: "aiven", Flags: map[string]*llx.Primitive{
		"token":                 llx.StringPrimitive("t"),
		connection.OptionAPIURL: llx.StringPrimitive(srv.URL),
	}})
	require.NoError(t, err)
	cli.Asset.Connections[0].Id = 1
	root, err := s.Connect(&plugin.ConnectReq{Asset: cli.Asset}, nil)
	require.NoError(t, err)
	assert.Equal(t, "aiven", root.Root)
	assert.Equal(t, "aiven", root.Asset.Platform.Name)
	require.Len(t, root.Inventory.GetSpec().GetAssets(), 1, "projects are discovered by default")

	child := root.Inventory.Spec.Assets[0]
	child.Connections[0].Id = 2
	child.Platform = nil // as when an inventory names only the connection
	child.PlatformIds = nil
	res, err := s.Connect(&plugin.ConnectReq{Asset: child}, nil)
	require.NoError(t, err)
	assert.Equal(t, "aiven.project", res.Root)
	assert.Equal(t, "aiven-project", res.Asset.Platform.Name)
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/aiven/project/prod"}, res.Asset.PlatformIds)
	assert.Nil(t, res.Inventory)

	data, err := s.GetData(&plugin.DataReq{Connection: 2, Resource: "aiven.project"})
	require.NoError(t, err)
	require.Empty(t, data.Error)
	assert.Equal(t, int32(1), projectReads.Load(), "the child reads the parent's cached project list")
}
