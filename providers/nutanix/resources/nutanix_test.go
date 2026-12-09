// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	clustermgmtconfig "github.com/nutanix/ntnx-api-golang-clients/clustermgmt-go-client/v4/models/clustermgmt/v4/config"
	vmmconfig "github.com/nutanix/ntnx-api-golang-clients/vmm-go-client/v4/models/vmm/v4/ahv/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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
			name:         "uefi with secure boot flag absent",
			body:         `{"extId":"vm-4","bootConfig":{"$objectType":"vmm.v4.ahv.config.UefiBoot"}}`,
			wantBootType: new("UEFI"),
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
		wantEnabled *bool
		wantVersion *string
	}{
		{
			// Synthetic: vTPM enabled, shaped after the v4.0 VM schema; no target showed this.
			name:        "vtpm enabled",
			body:        `{"extId":"vm-1","vtpmConfig":{"$objectType":"vmm.v4.ahv.config.VtpmConfig","isVtpmEnabled":true,"version":"2.0"}}`,
			wantEnabled: new(true),
			wantVersion: new("2.0"),
		},
		{
			// Synthetic: vTPM configuration present but disabled; no target showed this.
			name:        "vtpm disabled",
			body:        `{"extId":"vm-2","vtpmConfig":{"$objectType":"vmm.v4.ahv.config.VtpmConfig","isVtpmEnabled":false}}`,
			wantEnabled: new(false),
		},
		{
			// Synthetic: vTPM configuration that omits isVtpmEnabled; no target showed this.
			name:        "vtpm enabled flag absent",
			body:        `{"extId":"vm-4","vtpmConfig":{"$objectType":"vmm.v4.ahv.config.VtpmConfig","version":"2.0"}}`,
			wantVersion: new("2.0"),
		},
		{
			// Synthetic: VM record without a vTPM configuration; no target showed this.
			name:        "vtpm config absent",
			body:        `{"extId":"vm-3"}`,
			wantEnabled: new(false),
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

// Synthetic: a VM record that omits every optional flag, on the VM and on its
// disk, NIC and guest tools; no target showed this. Absent flags read as null,
// not false.
func TestNewMqlVmAbsentFlagsAreNull(t *testing.T) {
	vm := decodeVm(t, `{"extId":"vm-flags-absent",`+
		`"disks":[{"extId":"disk-1","backingInfo":{"$objectType":"vmm.v4.ahv.config.VmDisk","diskSizeBytes":1024}}],`+
		`"nics":[{"extId":"nic-1","backingInfo":{"macAddress":"50:6b:8d:00:00:01"}}],`+
		`"guestTools":{"version":"4.0"}}`)
	mqlVm, err := newMqlVm(newTestRuntime(), vm)
	require.NoError(t, err)
	for name, state := range map[string]plugin.State{
		"isAgentVm":                         mqlVm.IsAgentVm.State,
		"isCpuHotplugEnabled":               mqlVm.IsCpuHotplugEnabled.State,
		"isCpuPassthroughEnabled":           mqlVm.IsCpuPassthroughEnabled.State,
		"isMemoryOvercommitEnabled":         mqlVm.IsMemoryOvercommitEnabled.State,
		"isVcpuHardPinningEnabled":          mqlVm.IsVcpuHardPinningEnabled.State,
		"isGpuConsoleEnabled":               mqlVm.IsGpuConsoleEnabled.State,
		"isVgaConsoleEnabled":               mqlVm.IsVgaConsoleEnabled.State,
		"isScsiControllerEnabled":           mqlVm.IsScsiControllerEnabled.State,
		"isLiveMigrateCapable":              mqlVm.IsLiveMigrateCapable.State,
		"isCrossClusterMigrationInProgress": mqlVm.IsCrossClusterMigrationInProgress.State,
		"isBrandingEnabled":                 mqlVm.IsBrandingEnabled.State,
	} {
		assertNullState(t, "vm."+name, state)
	}

	disks, err := mqlVm.disks()
	require.NoError(t, err)
	require.Len(t, disks, 1)
	assertNullState(t, "vm.disk.isMigrationInProgress", disks[0].(*mqlNutanixVmDisk).IsMigrationInProgress.State)

	nics, err := mqlVm.nics()
	require.NoError(t, err)
	require.Len(t, nics, 1)
	assertNullState(t, "vm.nic.isConnected", nics[0].(*mqlNutanixVmNic).IsConnected.State)

	gt, err := mqlVm.guestTools()
	require.NoError(t, err)
	assertNullState(t, "vm.guestTools.isEnabled", gt.IsEnabled.State)
	assertNullState(t, "vm.guestTools.isInstalled", gt.IsInstalled.State)
	assertNullState(t, "vm.guestTools.isReachable", gt.IsReachable.State)
	assertNullState(t, "vm.guestTools.isIsoInserted", gt.IsIsoInserted.State)
	assertNullState(t, "vm.guestTools.isVssSnapshotCapable", gt.IsVssSnapshotCapable.State)
}

// Synthetic: reported VM flags pass through, including an explicit false.
func TestNewMqlVmFlagValues(t *testing.T) {
	vm := decodeVm(t, `{"extId":"vm-flags-set","isAgentVm":false,"isCpuHotplugEnabled":true,`+
		`"disks":[{"extId":"disk-1","backingInfo":{"$objectType":"vmm.v4.ahv.config.VmDisk","isMigrationInProgress":false}}],`+
		`"nics":[{"extId":"nic-1","backingInfo":{"isConnected":true}}],`+
		`"guestTools":{"isEnabled":true,"isReachable":false}}`)
	mqlVm, err := newMqlVm(newTestRuntime(), vm)
	require.NoError(t, err)
	assertBoolValue(t, "vm.isAgentVm", mqlVm.IsAgentVm, false)
	assertBoolValue(t, "vm.isCpuHotplugEnabled", mqlVm.IsCpuHotplugEnabled, true)

	disks, err := mqlVm.disks()
	require.NoError(t, err)
	require.Len(t, disks, 1)
	assertBoolValue(t, "vm.disk.isMigrationInProgress", disks[0].(*mqlNutanixVmDisk).IsMigrationInProgress, false)

	nics, err := mqlVm.nics()
	require.NoError(t, err)
	require.Len(t, nics, 1)
	assertBoolValue(t, "vm.nic.isConnected", nics[0].(*mqlNutanixVmNic).IsConnected, true)

	gt, err := mqlVm.guestTools()
	require.NoError(t, err)
	assertBoolValue(t, "vm.guestTools.isEnabled", gt.IsEnabled, true)
	assertBoolValue(t, "vm.guestTools.isReachable", gt.IsReachable, false)
}

// Synthetic: a host record that omits the optional flags; no target showed
// this. Absent flags read as null, not false.
func TestNewMqlHostAbsentFlagsAreNull(t *testing.T) {
	host, err := newMqlHost(newTestRuntime(), &clustermgmtconfig.Host{ExtId: new("host-flags-absent")})
	require.NoError(t, err)
	assertNullState(t, "host.isDegraded", host.IsDegraded.State)
	assertNullState(t, "host.isRebootPending", host.IsRebootPending.State)
	assertNullState(t, "host.isSecureBooted", host.IsSecureBooted.State)
	assertNullState(t, "host.isHardwareVirtualized", host.IsHardwareVirtualized.State)
	assertNullState(t, "host.hasCsr", host.HasCsr.State)
}

// Synthetic: reported host flags pass through, including an explicit false.
func TestNewMqlHostFlagValues(t *testing.T) {
	host, err := newMqlHost(newTestRuntime(), &clustermgmtconfig.Host{
		ExtId:          new("host-flags-set"),
		IsSecureBooted: new(false),
		IsDegraded:     new(true),
	})
	require.NoError(t, err)
	assertBoolValue(t, "host.isSecureBooted", host.IsSecureBooted, false)
	assertBoolValue(t, "host.isDegraded", host.IsDegraded, true)
}
