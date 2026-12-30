// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/ranger-rpc/codes"
	"go.mondoo.com/ranger-rpc/status"
)

func TestParseCLI_InstanceRequiresProjectAndZone(t *testing.T) {
	_, err := (&Service{}).ParseCLI(&plugin.ParseCLIReq{
		Connector: "gcp",
		Args:      []string{"instance", "my-vm"},
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, err.Error(), "--project-id")
	assert.Contains(t, err.Error(), "--zone")
}

func TestParseCLI_SnapshotRequiresProject(t *testing.T) {
	_, err := (&Service{}).ParseCLI(&plugin.ParseCLIReq{
		Connector: "gcp",
		Args:      []string{"snapshot", "my-snapshot"},
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, err.Error(), "--project-id")
}

func TestParseCLI_InstanceCreateSnapshot(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string]*llx.Primitive
		want  string
	}{
		{name: "flag set", flags: map[string]*llx.Primitive{"create-snapshot": llx.BoolPrimitive(true)}, want: "true"},
		{name: "flag false", flags: map[string]*llx.Primitive{"create-snapshot": llx.BoolPrimitive(false)}, want: "false"},
		{name: "flag absent", flags: map[string]*llx.Primitive{}, want: "false"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			flags := tc.flags
			flags["project-id"] = llx.StringPrimitive("my-project")
			flags["zone"] = llx.StringPrimitive("us-central1-a")
			res, err := (&Service{}).ParseCLI(&plugin.ParseCLIReq{
				Connector: "gcp",
				Args:      []string{"instance", "my-vm"},
				Flags:     flags,
			})
			require.NoError(t, err)
			conf := res.Asset.Connections[0]
			assert.Equal(t, tc.want, conf.Options["create-snapshot"])
			assert.Equal(t, "my-project", conf.Options["project-id"])
			assert.Equal(t, "us-central1-a", conf.Options["zone"])
		})
	}
}

func TestValidateInstanceTarget(t *testing.T) {
	assert.Error(t, validateInstanceTarget("", ""))
	assert.Error(t, validateInstanceTarget("my-project", ""))
	assert.Error(t, validateInstanceTarget("", "us-central1-a"))
	assert.NoError(t, validateInstanceTarget("my-project", "us-central1-a"))
}

func TestValidateSnapshotTarget(t *testing.T) {
	assert.Error(t, validateSnapshotTarget(""))
	assert.NoError(t, validateSnapshotTarget("my-project"))
}

// Synthetic: a discovered asset connects with its parent's connection id and
// must end up with the parent's HTTP client.
func TestConnectSharesTheParentsAuth(t *testing.T) {
	s := &Service{Service: plugin.NewService()}
	connect := func(id, parentId uint32) *connection.GcpConnection {
		asset := &inventory.Asset{Connections: []*inventory.Config{{
			Id: id, ParentConnectionId: parentId, Type: "gcp",
			Options: map[string]string{"project-id": "test-project"},
		}}}
		// Mark the connection as verified, so that connecting makes no API call.
		probe, err := connection.NewGcpConnection(id, asset, asset.Connections[0])
		require.NoError(t, err)
		_, _, err = s.Memoize(fmt.Sprintf("conn_%d", probe.Hash()), func() (any, error) { return nil, nil })
		require.NoError(t, err)

		conn, err := s.connect(&plugin.ConnectReq{Asset: asset}, nil)
		require.NoError(t, err)
		return conn.(*connection.GcpConnection)
	}

	parent := connect(1, 0)
	client := &http.Client{}
	parent.UseHTTPClient(client, "scope")

	got, err := connect(2, 1).Client("scope")
	require.NoError(t, err)
	assert.Same(t, client, got)

	// The parent can already be gone. The asset then builds its own.
	assert.NotPanics(t, func() { connect(3, 99) })
}
