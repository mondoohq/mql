// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	vmmconfig "github.com/nutanix/ntnx-api-golang-clients/vmm-go-client/v4/models/vmm/v4/ahv/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// decodeVm decodes a VM record the way the vmm client does, so the tests
// cover the SDK's JSON tags and its OneOf discriminator handling.
func decodeVm(t *testing.T, body string) *vmmconfig.Vm {
	t.Helper()
	vm := &vmmconfig.Vm{}
	require.NoError(t, json.Unmarshal([]byte(body), vm))
	return vm
}

func TestVmBootSettings(t *testing.T) {
	tests := []struct {
		name           string
		body           string
		wantBootType   *string
		wantSecureBoot *bool
	}{
		{
			// Synthetic: legacy BIOS boot, shaped after the v4.0 VM schema; no target showed this.
			name:           "legacy boot",
			body:           `{"extId":"vm-1","bootConfig":{"$objectType":"vmm.v4.ahv.config.LegacyBoot","bootOrder":["CDROM","DISK","NETWORK"]}}`,
			wantBootType:   new("LEGACY"),
			wantSecureBoot: new(false),
		},
		{
			// Synthetic: UEFI with Secure Boot on; no target showed this.
			name:           "uefi with secure boot",
			body:           `{"extId":"vm-2","bootConfig":{"$objectType":"vmm.v4.ahv.config.UefiBoot","isSecureBootEnabled":true}}`,
			wantBootType:   new("UEFI"),
			wantSecureBoot: new(true),
		},
		{
			// Synthetic: UEFI with Secure Boot explicitly off; no target showed this.
			name:           "uefi without secure boot",
			body:           `{"extId":"vm-3","bootConfig":{"$objectType":"vmm.v4.ahv.config.UefiBoot","isSecureBootEnabled":false}}`,
			wantBootType:   new("UEFI"),
			wantSecureBoot: new(false),
		},
		{
			// Synthetic: UEFI record that omits isSecureBootEnabled; no target showed this.
			name:           "uefi with secure boot flag absent",
			body:           `{"extId":"vm-4","bootConfig":{"$objectType":"vmm.v4.ahv.config.UefiBoot"}}`,
			wantBootType:   new("UEFI"),
			wantSecureBoot: new(false),
		},
		{
			// Synthetic: VM record without a boot configuration; no target showed this.
			name: "boot config absent",
			body: `{"extId":"vm-5"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vm := decodeVm(t, tt.body)
			bootType, secureBoot := vmBootSettings(vm.BootConfig)
			assert.Equal(t, tt.wantBootType, bootType)
			assert.Equal(t, tt.wantSecureBoot, secureBoot)
		})
	}
}

func TestVmBootSettingsEmptyOneOf(t *testing.T) {
	// Synthetic: a OneOf holding no variant, as a newer API might send; no target showed this.
	bootType, secureBoot := vmBootSettings(vmmconfig.NewOneOfVmBootConfig())
	assert.Nil(t, bootType)
	assert.Nil(t, secureBoot)
}

func TestVmVtpmSettings(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		wantEnabled bool
		wantVersion *string
	}{
		{
			// Synthetic: vTPM enabled, shaped after the v4.0 VM schema; no target showed this.
			name:        "vtpm enabled",
			body:        `{"extId":"vm-1","vtpmConfig":{"$objectType":"vmm.v4.ahv.config.VtpmConfig","isVtpmEnabled":true,"version":"2.0"}}`,
			wantEnabled: true,
			wantVersion: new("2.0"),
		},
		{
			// Synthetic: vTPM configuration present but disabled; no target showed this.
			name:        "vtpm disabled",
			body:        `{"extId":"vm-2","vtpmConfig":{"$objectType":"vmm.v4.ahv.config.VtpmConfig","isVtpmEnabled":false}}`,
			wantEnabled: false,
		},
		{
			// Synthetic: VM record without a vTPM configuration; no target showed this.
			name:        "vtpm config absent",
			body:        `{"extId":"vm-3"}`,
			wantEnabled: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vm := decodeVm(t, tt.body)
			enabled, version := vmVtpmSettings(vm.VtpmConfig)
			assert.Equal(t, tt.wantEnabled, enabled)
			assert.Equal(t, tt.wantVersion, version)
		})
	}
}
