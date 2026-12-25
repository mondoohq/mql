// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/simulator/esx"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
	"go.mondoo.com/mql/providers/vsphere/resources/resourceclient"
)

// Synthetic (vcsim): a simulator VM reconfigured through the vSphere API and
// read back from it.
func TestVmConfigSettingsFrom_Simulator(t *testing.T) {
	simulator.Test(func(ctx context.Context, c *vim25.Client) {
		finder := find.NewFinder(c, true)
		dc, err := finder.DefaultDatacenter(ctx)
		require.NoError(t, err)
		finder.SetDatacenter(dc)
		vms, err := finder.VirtualMachineList(ctx, "*")
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(vms), 2)
		vm, plainVm := vms[0], vms[1]

		task, err := vm.Reconfigure(ctx, types.VirtualMachineConfigSpec{
			GuestId:           "ubuntu64Guest",
			MigrateEncryption: string(types.VirtualMachineConfigSpecEncryptedVMotionModesRequired),
			FtEncryptionMode:  string(types.VirtualMachineConfigSpecEncryptedFtModesFtEncryptionRequired),
			Flags:             &types.VirtualMachineFlagInfo{EnableLogging: types.NewBool(false)},
			Tools:             &types.ToolsConfigInfo{ToolsUpgradePolicy: string(types.UpgradePolicyUpgradeAtPowerCycle)},
		})
		require.NoError(t, err)
		require.NoError(t, task.Wait(ctx))

		got := vmConfigSettingsFrom(fetchSimulatorVmConfig(t, ctx, vm))
		require.NotNil(t, got.hardwareVersion)
		assert.Equal(t, esx.HardwareVersion, *got.hardwareVersion)
		require.NotNil(t, got.guestId)
		assert.Equal(t, "ubuntu64Guest", *got.guestId)
		require.NotNil(t, got.migrateEncryption)
		assert.Equal(t, "required", *got.migrateEncryption)
		require.NotNil(t, got.ftEncryptionMode)
		assert.Equal(t, "ftEncryptionRequired", *got.ftEncryptionMode)
		require.NotNil(t, got.loggingEnabled)
		assert.False(t, *got.loggingEnabled)
		require.NotNil(t, got.toolsUpgradePolicy)
		assert.Equal(t, "upgradeAtPowerCycle", *got.toolsUpgradePolicy)

		// The other VM was not reconfigured, so the encryption modes it never
		// set read as empty rather than borrowing the first VM's values.
		plain := vmConfigSettingsFrom(fetchSimulatorVmConfig(t, ctx, plainVm))
		require.NotNil(t, plain.migrateEncryption)
		assert.Equal(t, "", *plain.migrateEncryption)
		require.NotNil(t, plain.hardwareVersion)
		assert.Equal(t, esx.HardwareVersion, *plain.hardwareVersion)
	})
}

// Synthetic: configuration shapes no simulator run produced.
func TestVmConfigSettingsFrom_Synthetic(t *testing.T) {
	t.Run("no config leaves every field null", func(t *testing.T) {
		got := vmConfigSettingsFrom(nil)
		assert.Nil(t, got.hardwareVersion)
		assert.Nil(t, got.guestId)
		assert.Nil(t, got.migrateEncryption)
		assert.Nil(t, got.ftEncryptionMode)
		assert.Nil(t, got.loggingEnabled)
		assert.Nil(t, got.toolsUpgradePolicy)
	})

	t.Run("unreported logging flag is null, not false", func(t *testing.T) {
		got := vmConfigSettingsFrom(&types.VirtualMachineConfigInfo{Version: "vmx-21"})
		assert.Nil(t, got.loggingEnabled)
		require.NotNil(t, got.hardwareVersion)
		assert.Equal(t, "vmx-21", *got.hardwareVersion)
	})

	t.Run("logging enabled reads true", func(t *testing.T) {
		got := vmConfigSettingsFrom(&types.VirtualMachineConfigInfo{
			Flags: types.VirtualMachineFlagInfo{EnableLogging: types.NewBool(true)},
		})
		require.NotNil(t, got.loggingEnabled)
		assert.True(t, *got.loggingEnabled)
	})

	t.Run("no tools config reads an empty upgrade policy", func(t *testing.T) {
		got := vmConfigSettingsFrom(&types.VirtualMachineConfigInfo{})
		require.NotNil(t, got.toolsUpgradePolicy)
		assert.Equal(t, "", *got.toolsUpgradePolicy)
	})
}

// Synthetic (vcsim): the simulator models none of the confidential computing
// settings, so this covers the fetch path rather than the values. The VM is
// read with resourceclient.VmInfo, the call discovery makes, to show the
// config it returns answers vSGX (false) while the unreported SEV and TDX
// flags stay null.
func TestVmConfidentialComputing_Simulator(t *testing.T) {
	simulator.Test(func(ctx context.Context, c *vim25.Client) {
		finder := find.NewFinder(c, true)
		dc, err := finder.DefaultDatacenter(ctx)
		require.NoError(t, err)
		finder.SetDatacenter(dc)
		vms, err := finder.VirtualMachineList(ctx, "*")
		require.NoError(t, err)
		require.NotEmpty(t, vms)

		info, err := resourceclient.VmInfo(ctx, vms[0])
		require.NoError(t, err)
		got := vmConfigSettingsFrom(info.Config)
		require.NotNil(t, got.sgxEnabled)
		assert.False(t, *got.sgxEnabled)
		assert.Nil(t, got.sgxRequireAttestation)
		assert.Nil(t, got.sevEnabled)
		assert.Nil(t, got.sevSnpEnabled)
		assert.Nil(t, got.tdxEnabled)
	})
}

// Synthetic: confidential computing configurations built by hand; no vSphere
// target was available.
func TestVmConfigSettingsFrom_ConfidentialComputing(t *testing.T) {
	t.Run("no config leaves every setting null", func(t *testing.T) {
		got := vmConfigSettingsFrom(nil)
		assert.Nil(t, got.sevEnabled)
		assert.Nil(t, got.sevSnpEnabled)
		assert.Nil(t, got.tdxEnabled)
		assert.Nil(t, got.sgxEnabled)
		assert.Nil(t, got.sgxRequireAttestation)
	})

	t.Run("SEV-SNP enabled, TDX disabled, SEV unreported", func(t *testing.T) {
		got := vmConfigSettingsFrom(&types.VirtualMachineConfigInfo{
			SevSnpEnabled: types.NewBool(true),
			TdxEnabled:    types.NewBool(false),
		})
		require.NotNil(t, got.sevSnpEnabled)
		assert.True(t, *got.sevSnpEnabled)
		require.NotNil(t, got.tdxEnabled)
		assert.False(t, *got.tdxEnabled)
		assert.Nil(t, got.sevEnabled)
	})

	t.Run("SEV enabled", func(t *testing.T) {
		got := vmConfigSettingsFrom(&types.VirtualMachineConfigInfo{SevEnabled: types.NewBool(true)})
		require.NotNil(t, got.sevEnabled)
		assert.True(t, *got.sevEnabled)
	})

	t.Run("TDX enabled", func(t *testing.T) {
		got := vmConfigSettingsFrom(&types.VirtualMachineConfigInfo{TdxEnabled: types.NewBool(true)})
		require.NotNil(t, got.tdxEnabled)
		assert.True(t, *got.tdxEnabled)
	})

	t.Run("vSGX with an EPC and required attestation", func(t *testing.T) {
		got := vmConfigSettingsFrom(&types.VirtualMachineConfigInfo{
			SgxInfo: &types.VirtualMachineSgxInfo{EpcSize: 64, RequireAttestation: types.NewBool(true)},
		})
		require.NotNil(t, got.sgxEnabled)
		assert.True(t, *got.sgxEnabled)
		require.NotNil(t, got.sgxRequireAttestation)
		assert.True(t, *got.sgxRequireAttestation)
	})

	t.Run("vSGX without the attestation setting", func(t *testing.T) {
		got := vmConfigSettingsFrom(&types.VirtualMachineConfigInfo{
			SgxInfo: &types.VirtualMachineSgxInfo{EpcSize: 64},
		})
		require.NotNil(t, got.sgxEnabled)
		assert.True(t, *got.sgxEnabled)
		assert.Nil(t, got.sgxRequireAttestation)
	})

	t.Run("sgxInfo without an EPC is not vSGX", func(t *testing.T) {
		got := vmConfigSettingsFrom(&types.VirtualMachineConfigInfo{
			SgxInfo: &types.VirtualMachineSgxInfo{EpcSize: 0, RequireAttestation: types.NewBool(true)},
		})
		require.NotNil(t, got.sgxEnabled)
		assert.False(t, *got.sgxEnabled)
		assert.Nil(t, got.sgxRequireAttestation)
	})
}

// Synthetic: VM configurations built by hand; no vSphere target was available.
func TestVmCryptoKeyIds(t *testing.T) {
	keyId, providerId := vmCryptoKeyIds(nil)
	assert.Equal(t, "", keyId)
	assert.Equal(t, "", providerId)

	// Unencrypted VM: a config without a KeyId.
	keyId, providerId = vmCryptoKeyIds(&mo.VirtualMachine{Config: &types.VirtualMachineConfigInfo{}})
	assert.Equal(t, "", keyId)
	assert.Equal(t, "", providerId)

	keyId, providerId = vmCryptoKeyIds(&mo.VirtualMachine{Config: &types.VirtualMachineConfigInfo{
		KeyId: &types.CryptoKeyId{
			KeyId:      "4a1f9e5c-0000-4000-8000-000000000002",
			ProviderId: &types.KeyProviderId{Id: "kms-cluster-b"},
		},
	}})
	assert.Equal(t, "4a1f9e5c-0000-4000-8000-000000000002", keyId)
	assert.Equal(t, "kms-cluster-b", providerId)

	// A key without a provider keeps its key ID and reports no provider.
	keyId, providerId = vmCryptoKeyIds(&mo.VirtualMachine{Config: &types.VirtualMachineConfigInfo{
		KeyId: &types.CryptoKeyId{KeyId: "k2"},
	}})
	assert.Equal(t, "k2", keyId)
	assert.Equal(t, "", providerId)
}

// Synthetic: vCenter returns no configuration for a VM whose files it cannot
// reach; no target showed this.
func TestVmArgsWithoutConfig(t *testing.T) {
	vm := &mo.VirtualMachine{}
	vm.Name = "unreachable"
	args := vmArgs(vm)
	assert.Equal(t, "unreachable", args["name"].Value)
	for _, field := range []string{"secureBootEnabled", "encrypted", "numCpu", "bootFirmware", "createDate"} {
		assert.Nil(t, args[field].Value, field)
	}
}

// Synthetic: a creation date vCenter leaves unset decodes to year 1.
func TestVmArgsCreateDate(t *testing.T) {
	vm := &mo.VirtualMachine{Config: &types.VirtualMachineConfigInfo{CreateDate: &time.Time{}}}
	assert.Nil(t, vmArgs(vm)["createDate"].Value)

	created := time.Date(2026, 12, 21, 20, 11, 54, 0, time.UTC)
	vm.Config.CreateDate = &created
	assert.Equal(t, &created, vmArgs(vm)["createDate"].Value)
}
