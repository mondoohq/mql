// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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
