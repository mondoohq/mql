// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/cloud"
)

func TestIMDSProbeApplies(t *testing.T) {
	runs := shared.Capability_RunCommand | shared.Capability_File
	tests := []struct {
		name      string
		connType  shared.ConnectionType
		caps      shared.Capabilities
		provider  cloud.Provider
		want      bool
		wantError string
	}{
		// Synthetic: the probe runs on the host over local and ssh connections on AWS.
		{name: "local on aws", connType: shared.Type_Local, caps: runs, provider: cloud.AWS, want: true},
		{name: "ssh on aws", connType: shared.Type_SSH, caps: runs, provider: cloud.AWS, want: true},
		// Synthetic: another cloud makes the field null, not an error.
		{name: "ssh on gcp", connType: shared.Type_SSH, caps: runs, provider: cloud.Provider("GCP"), want: false},
		// Synthetic: a container or image would not describe the host.
		{name: "container", connType: shared.Type_DockerContainer, caps: runs, provider: cloud.AWS, wantError: "docker-container"},
		{name: "image", connType: shared.Type_DockerImage, caps: shared.Capability_File, provider: cloud.AWS, wantError: "docker-image"},
		{name: "mounted filesystem", connType: shared.Type_FileSystem, caps: shared.Capability_File, provider: cloud.AWS, wantError: "filesystem"},
		{name: "device", connType: shared.Type_Device, caps: shared.Capability_File, provider: cloud.AWS, wantError: "device"},
		// Synthetic: a host connection that cannot run commands.
		{name: "ssh without commands", connType: shared.Type_SSH, caps: shared.Capability_File, provider: cloud.AWS, wantError: "runs commands"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := imdsProbeApplies(tc.connType, tc.caps, tc.provider)
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				assert.False(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
