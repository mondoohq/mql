// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vsphere/connection"
	"go.mondoo.com/mql/providers/vsphere/resources/resourceclient"
)

type mqlVsphereVmInternal struct {
	vm     *mo.VirtualMachine
	vmOnce sync.Once
}

func (v *mqlVsphereVm) setVm(m *mo.VirtualMachine) {
	v.vmOnce.Do(func() {
		v.vm = m
	})
}

// initVsphereVm resolves `vsphere.vm` on an asset that is a virtual machine. It
// goes through the same builder as vsphere.datacenter.vms, so both views of a
// VM carry the same fields.
func initVsphereVm(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.VsphereConnection)
	identifier, err := conn.Identifier()
	if err != nil || !connection.IsVsphereResourceID(identifier) {
		return nil, nil, errors.New("vsphere.vm is ambiguous on this connection; use vsphere.datacenters.vms to enumerate the virtual machines")
	}
	moid, err := connection.ParseVsphereResourceID(identifier)
	if err != nil {
		return nil, nil, err
	}
	if moid.Type != "VirtualMachine" {
		return nil, nil, errors.New("vsphere.vm is not supported for vsphere type " + moid.Type)
	}
	vm, err := getClientInstance(conn).VirtualMachineByMoid(moid)
	if err != nil {
		return nil, nil, fmt.Errorf("could not find the virtual machine via platform id %s: %w", identifier, err)
	}
	vms, err := newVsphereVmResources(runtime, []*object.VirtualMachine{vm})
	if err != nil {
		return nil, nil, err
	}
	return nil, vms[0].(*mqlVsphereVm), nil
}

func (v *mqlVsphereVm) id() (string, error) {
	return v.Moid.Data, nil
}

func (v *mqlVsphereVm) advancedSettings() (map[string]any, error) {
	conn := v.MqlRuntime.Connection.(*connection.VsphereConnection)
	vClient := getClientInstance(conn)

	if v.InventoryPath.Error != nil {
		return nil, v.InventoryPath.Error
	}
	path := v.InventoryPath.Data

	vm, err := vClient.VirtualMachineByInventoryPath(path)
	if err != nil {
		return nil, err
	}

	return resourceclient.AdvancedSettings(vm)
}

// kmsCluster resolves the typed vsphere.kmsCluster providing this VM's
// encryption key via the kmsClusters map on the cached inventory; null when
// the VM isn't encrypted or the provider isn't in the registered list.
func (v *mqlVsphereVm) kmsCluster() (*mqlVsphereKmsCluster, error) {
	_, providerId := vmCryptoKeyIds(v.vm)
	if providerId == "" {
		v.KmsCluster.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	inv, err := loadVsphereInventory(v.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if cluster, ok := inv.kmsClusters[providerId]; ok {
		return cluster, nil
	}
	v.KmsCluster.State = plugin.StateIsNull | plugin.StateIsSet
	return nil, nil
}

// encryptionKey returns the key that encrypts this VM; null when the VM is
// not encrypted.
func (v *mqlVsphereVm) encryptionKey() (*mqlVsphereEncryptionKey, error) {
	keyId, providerId := vmCryptoKeyIds(v.vm)
	if keyId == "" {
		v.EncryptionKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newEncryptionKey(v.MqlRuntime, keyId, providerId)
}

// vmCryptoKeyIds returns the key and provider IDs of the VM's encryption key,
// both empty when the VM is not encrypted.
func vmCryptoKeyIds(vm *mo.VirtualMachine) (keyId, providerId string) {
	if vm == nil || vm.Config == nil || vm.Config.KeyId == nil {
		return "", ""
	}
	keyId = vm.Config.KeyId.KeyId
	if vm.Config.KeyId.ProviderId != nil {
		providerId = vm.Config.KeyId.ProviderId.Id
	}
	return keyId, providerId
}

// vmConfigSettings holds scalar VM configuration fields read from
// VirtualMachineConfigInfo. A nil pointer means vCenter did not report the
// value, which surfaces as null rather than an invented default.
type vmConfigSettings struct {
	hardwareVersion    *string
	guestId            *string
	migrateEncryption  *string
	ftEncryptionMode   *string
	loggingEnabled     *bool
	toolsUpgradePolicy *string
	// Confidential computing settings. sev, sevSnp and tdx are nil when the
	// API version predates the setting; sgxEnabled is nil only without a
	// config; sgxRequireAttestation is nil unless vSGX is configured and
	// the API version reports it.
	sevEnabled            *bool
	sevSnpEnabled         *bool
	tdxEnabled            *bool
	sgxEnabled            *bool
	sgxRequireAttestation *bool
}

func vmConfigSettingsFrom(cfg *types.VirtualMachineConfigInfo) vmConfigSettings {
	if cfg == nil {
		return vmConfigSettings{}
	}
	toolsUpgradePolicy := ""
	if cfg.Tools != nil {
		toolsUpgradePolicy = cfg.Tools.ToolsUpgradePolicy
	}
	// vSGX is on when the VM has an enclave page cache (EPC); an sgxInfo
	// with a zero EPC size does not give the guest any enclave memory.
	sgxEnabled := cfg.SgxInfo != nil && cfg.SgxInfo.EpcSize > 0
	var sgxRequireAttestation *bool
	if sgxEnabled {
		sgxRequireAttestation = cfg.SgxInfo.RequireAttestation
	}
	return vmConfigSettings{
		hardwareVersion:       &cfg.Version,
		guestId:               &cfg.GuestId,
		migrateEncryption:     &cfg.MigrateEncryption,
		ftEncryptionMode:      &cfg.FtEncryptionMode,
		loggingEnabled:        cfg.Flags.EnableLogging,
		toolsUpgradePolicy:    &toolsUpgradePolicy,
		sevEnabled:            cfg.SevEnabled,
		sevSnpEnabled:         cfg.SevSnpEnabled,
		tdxEnabled:            cfg.TdxEnabled,
		sgxEnabled:            &sgxEnabled,
		sgxRequireAttestation: sgxRequireAttestation,
	}
}

// vmConfigFields are the vsphere.vm fields read from the VM's configuration.
// vCenter returns no configuration for a VM whose files it cannot reach, and
// then none of these are known.
var vmConfigFields = []string{
	"bootFirmware", "secureBootEnabled", "vbsEnabled", "encrypted", "encryptionKeyId", "vtpmPresent",
	"numCpu", "memoryMB", "cpuHotAddEnabled", "memoryHotAddEnabled", "annotation", "createDate",
	"instanceUuid", "biosUuid", "template",
}

// vmArgs returns the vsphere.vm arguments that come from the VM object itself.
func vmArgs(vm *mo.VirtualMachine) map[string]*llx.RawData {
	if vm == nil {
		vm = &mo.VirtualMachine{}
	}
	cfg := vm.Config
	settings := vmConfigSettingsFrom(cfg)

	guest := vm.Guest
	if guest == nil {
		guest = &types.GuestInfo{}
	}
	args := map[string]*llx.RawData{
		"name":                  llx.StringData(vm.Name),
		"powerState":            llx.StringData(string(vm.Runtime.PowerState)),
		"numSnapshots":          llx.IntData(int64(countSnapshots(vm.Snapshot))),
		"vmwareToolsRunning":    llx.BoolData(guest.ToolsRunningStatus == string(types.VirtualMachineToolsRunningStatusGuestToolsRunning)),
		"vmwareToolsVersion":    llx.StringData(guest.ToolsVersion),
		"guestIpAddress":        llx.StringData(guest.IpAddress),
		"guestHostname":         llx.StringData(guest.HostName),
		"hardwareVersion":       llx.StringDataPtr(settings.hardwareVersion),
		"guestId":               llx.StringDataPtr(settings.guestId),
		"migrateEncryption":     llx.StringDataPtr(settings.migrateEncryption),
		"ftEncryptionMode":      llx.StringDataPtr(settings.ftEncryptionMode),
		"loggingEnabled":        llx.BoolDataPtr(settings.loggingEnabled),
		"toolsUpgradePolicy":    llx.StringDataPtr(settings.toolsUpgradePolicy),
		"sevEnabled":            llx.BoolDataPtr(settings.sevEnabled),
		"sevSnpEnabled":         llx.BoolDataPtr(settings.sevSnpEnabled),
		"tdxEnabled":            llx.BoolDataPtr(settings.tdxEnabled),
		"sgxEnabled":            llx.BoolDataPtr(settings.sgxEnabled),
		"sgxRequireAttestation": llx.BoolDataPtr(settings.sgxRequireAttestation),
	}
	if cfg == nil {
		for _, field := range vmConfigFields {
			args[field] = llx.NilData
		}
		return args
	}

	if cfg.Name != "" {
		args["name"] = llx.StringData(cfg.Name)
	}
	keyId, _ := vmCryptoKeyIds(vm)
	vtpmPresent := false
	for _, dev := range cfg.Hardware.Device {
		if _, ok := dev.(*types.VirtualTPM); ok {
			vtpmPresent = true
			break
		}
	}
	var createDate *time.Time
	if cfg.CreateDate != nil {
		createDate = nonZeroTime(*cfg.CreateDate)
	}
	args["bootFirmware"] = llx.StringData(cfg.Firmware)
	args["secureBootEnabled"] = llx.BoolData(cfg.BootOptions != nil && boolValue(cfg.BootOptions.EfiSecureBootEnabled))
	args["vbsEnabled"] = llx.BoolData(boolValue(cfg.Flags.VbsEnabled))
	args["encrypted"] = llx.BoolData(cfg.KeyId != nil)
	args["encryptionKeyId"] = llx.StringData(keyId)
	args["vtpmPresent"] = llx.BoolData(vtpmPresent)
	args["numCpu"] = llx.IntData(int64(cfg.Hardware.NumCPU))
	args["memoryMB"] = llx.IntData(int64(cfg.Hardware.MemoryMB))
	args["cpuHotAddEnabled"] = llx.BoolData(boolValue(cfg.CpuHotAddEnabled))
	args["memoryHotAddEnabled"] = llx.BoolData(boolValue(cfg.MemoryHotAddEnabled))
	args["annotation"] = llx.StringData(cfg.Annotation)
	args["createDate"] = llx.TimeDataPtr(createDate)
	args["instanceUuid"] = llx.StringData(cfg.InstanceUuid)
	args["biosUuid"] = llx.StringData(cfg.Uuid)
	args["template"] = llx.BoolData(cfg.Template)
	return args
}
