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

// decodeCluster decodes a cluster record the way the clustermgmt client does,
// so the tests cover the SDK's JSON tags and its enum decoding.
func decodeCluster(t *testing.T, body string) clustermgmtconfig.Cluster {
	t.Helper()
	c := clustermgmtconfig.Cluster{}
	require.NoError(t, json.Unmarshal([]byte(body), &c))
	return c
}

// Synthetic: a Prism Central cluster list shaped after the v4.0 ListClusters
// schema, where Prism Central lists itself with the PRISM_CENTRAL function; no
// target showed this.
const (
	aosClusterJSON = `{"extId":"aos-1","name":"prod","config":{"clusterFunction":["AOS"]}}`
	pcClusterJSON  = `{"extId":"pc-1","name":"pc","config":{"clusterFunction":["PRISM_CENTRAL"]}}`
)

func TestFindPrismCentral(t *testing.T) {
	aos := decodeCluster(t, aosClusterJSON)
	pc := decodeCluster(t, pcClusterJSON)
	// Synthetic: a PRISM_CENTRAL record without an extId cannot back a resource.
	pcNoID := decodeCluster(t, `{"name":"pc","config":{"clusterFunction":["PRISM_CENTRAL"]}}`)

	assert.True(t, isPrismCentralCluster(&pc))
	assert.False(t, isPrismCentralCluster(&aos))
	assert.False(t, isPrismCentralCluster(&clustermgmtconfig.Cluster{ExtId: new("no-config")}))
	assert.False(t, isPrismCentralCluster(nil))

	got := findPrismCentral([]clustermgmtconfig.Cluster{aos, pcNoID, pc})
	require.NotNil(t, got)
	assert.Equal(t, "pc-1", *got.ExtId)

	assert.Nil(t, findPrismCentral([]clustermgmtconfig.Cluster{aos, pcNoID}))
	assert.Nil(t, findPrismCentral(nil))
}

// seedClusters primes the root resource's cluster list so prismCentral
// resolves without a connection.
func seedClusters(t *testing.T, runtime *plugin.Runtime, clusters ...clustermgmtconfig.Cluster) {
	t.Helper()
	root, err := getMqlNutanix(runtime)
	require.NoError(t, err)
	root.cacheClusters = clusters
	root.clustersFetched = true
}

func TestPrismCentralReferences(t *testing.T) {
	runtime := newTestRuntime()
	aos := decodeCluster(t, aosClusterJSON)
	pc := decodeCluster(t, pcClusterJSON)
	seedClusters(t, runtime, aos, pc)

	mqlAos, err := newMqlCluster(runtime, &aos)
	require.NoError(t, err)
	got, err := mqlAos.prismCentral()
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "pc-1", got.Id.Data)

	// The Prism Central record does not point at itself.
	mqlPc, err := newMqlCluster(runtime, &pc)
	require.NoError(t, err)
	self, err := mqlPc.prismCentral()
	require.NoError(t, err)
	assert.Nil(t, self)
	assertNullState(t, "cluster.prismCentral", mqlPc.PrismCentral.State)

	host, err := newMqlHost(runtime, &clustermgmtconfig.Host{ExtId: new("host-1"), Cluster: &clustermgmtconfig.ClusterReference{Uuid: new("aos-1")}})
	require.NoError(t, err)
	hostPc, err := host.prismCentral()
	require.NoError(t, err)
	require.NotNil(t, hostPc)
	assert.Equal(t, "pc-1", hostPc.Id.Data)
}

func TestPrismCentralAbsentIsNull(t *testing.T) {
	runtime := newTestRuntime()
	aos := decodeCluster(t, aosClusterJSON)
	seedClusters(t, runtime, aos)

	root, err := getMqlNutanix(runtime)
	require.NoError(t, err)
	pc, err := root.prismCentral()
	require.NoError(t, err)
	assert.Nil(t, pc)
	assertNullState(t, "nutanix.prismCentral", root.PrismCentral.State)

	host, err := newMqlHost(runtime, &clustermgmtconfig.Host{ExtId: new("host-2")})
	require.NoError(t, err)
	hostPc, err := host.prismCentral()
	require.NoError(t, err)
	assert.Nil(t, hostPc)
	assertNullState(t, "host.prismCentral", host.PrismCentral.State)
}

// Synthetic: Pulse with full PII scrubbing; no target showed this.
func TestNewMqlClusterPulsePiiScrubbingLevel(t *testing.T) {
	runtime := newTestRuntime()
	c := decodeCluster(t, `{"extId":"aos-pulse","config":{"pulseStatus":{"isEnabled":true,"piiScrubbingLevel":"ALL"}}}`)
	mqlCluster, err := newMqlCluster(runtime, &c)
	require.NoError(t, err)
	assert.Equal(t, "ALL", mqlCluster.PulsePiiScrubbingLevel.Data)

	bare := decodeCluster(t, `{"extId":"aos-no-pulse"}`)
	mqlBare, err := newMqlCluster(runtime, &bare)
	require.NoError(t, err)
	assert.Equal(t, "", mqlBare.PulsePiiScrubbingLevel.Data)
}

// Synthetic: cluster network block with backplane segmentation, a vCenter
// registration, an SMTP server and a proxy allowlist, shaped after the v4.0
// ClusterNetworkReference schema; no target showed this.
func TestClusterNetworkExposureFields(t *testing.T) {
	runtime := newTestRuntime()
	c := decodeCluster(t, `{"extId":"aos-net","network":{`+
		`"backplane":{"isSegmentationEnabled":true,"subnet":{"value":"192.168.5.0"},"netmask":{"value":"255.255.255.0"},"vlanTag":42},`+
		`"managementServer":{"type":"VCENTER","ip":{"ipv4":{"value":"10.1.1.10"}},"isRegistered":false},`+
		`"smtpServer":{"emailAddress":"alerts@example.com","type":"STARTTLS","server":{"ipAddress":{"fqdn":{"value":"smtp.example.com"}},"port":587,"password":"not-a-real-value"}},`+
		`"httpProxyWhiteList":[{"target":"10.0.0.0/255.0.0.0","targetType":"IPV4_NETWORK_MASK"},{"target":".example.com","targetType":"DOMAIN_NAME_SUFFIX"}]}}`)
	mqlCluster, err := newMqlCluster(runtime, &c)
	require.NoError(t, err)
	n, err := mqlCluster.network()
	require.NoError(t, err)

	assertBoolValue(t, "network.backplaneSegmentationEnabled", n.BackplaneSegmentationEnabled, true)
	assert.Equal(t, "192.168.5.0", n.BackplaneSubnet.Data)
	assert.Equal(t, "255.255.255.0", n.BackplaneNetmask.Data)
	assert.Equal(t, int64(42), n.BackplaneVlanTag.Data)
	assert.Equal(t, "VCENTER", n.ManagementServerType.Data)
	assert.Equal(t, "10.1.1.10", n.ManagementServerAddress.Data)
	assertBoolValue(t, "network.managementServerRegistered", n.ManagementServerRegistered, false)
	assert.Equal(t, "smtp.example.com", n.SmtpServerAddress.Data)
	assert.Equal(t, int64(587), n.SmtpServerPort.Data)
	assert.Equal(t, []any{
		map[string]any{"target": "10.0.0.0/255.0.0.0", "targetType": "IPV4_NETWORK_MASK"},
		map[string]any{"target": ".example.com", "targetType": "DOMAIN_NAME_SUFFIX"},
	}, n.HttpProxyExemptions.Data)
}

// Synthetic: a network block without backplane, management server or SMTP
// server; no target showed this. Absent flags and ports read as null.
func TestClusterNetworkExposureFieldsAbsent(t *testing.T) {
	runtime := newTestRuntime()
	c := decodeCluster(t, `{"extId":"aos-net-bare","network":{"fqdn":"prod.example.com"}}`)
	mqlCluster, err := newMqlCluster(runtime, &c)
	require.NoError(t, err)
	n, err := mqlCluster.network()
	require.NoError(t, err)

	assertNullState(t, "network.backplaneSegmentationEnabled", n.BackplaneSegmentationEnabled.State)
	assertNullState(t, "network.backplaneVlanTag", n.BackplaneVlanTag.State)
	assertNullState(t, "network.managementServerRegistered", n.ManagementServerRegistered.State)
	assertNullState(t, "network.smtpServerPort", n.SmtpServerPort.State)
	assert.Equal(t, "", n.ManagementServerType.Data)
	assert.Empty(t, n.HttpProxyExemptions.Data)
}

// Synthetic: SNMP configuration shaped after the v4.0 SnmpConfig schema, with
// one user carrying both keys; no target showed this.
func TestSnmpDicts(t *testing.T) {
	cfg := &clustermgmtconfig.SnmpConfig{}
	require.NoError(t, json.Unmarshal([]byte(`{"isEnabled":true,`+
		`"transports":[{"protocol":"UDP","port":161},{"protocol":"TCP6","port":1161}],`+
		`"users":[{"username":"monitor","authType":"SHA","authKey":"auth-secret","privType":"AES","privKey":"priv-secret"},{"username":"legacy","authType":"MD5"}]}`), cfg))

	assert.Equal(t, []any{
		map[string]any{"protocol": "UDP", "port": int64(161)},
		map[string]any{"protocol": "TCP6", "port": int64(1161)},
	}, snmpTransportDicts(cfg))
	// The keys are secrets: only username, authType and privType are copied.
	assert.Equal(t, []any{
		map[string]any{"username": "monitor", "authType": "SHA", "privType": "AES"},
		map[string]any{"username": "legacy", "authType": "MD5"},
	}, snmpUserDicts(cfg))

	assert.Empty(t, snmpTransportDicts(nil))
	assert.Empty(t, snmpUserDicts(nil))
}

// Synthetic: the API returned no SNMP configuration; snmpEnabled is null, not
// false. A returned configuration passes its flag through.
func TestClusterSnmpEnabledAbsentIsNull(t *testing.T) {
	runtime := newTestRuntime()
	c := decodeCluster(t, `{"extId":"aos-snmp-absent"}`)
	mqlCluster, err := newMqlCluster(runtime, &c)
	require.NoError(t, err)
	mqlCluster.snmpFetched = true

	_, err = mqlCluster.snmpEnabled()
	require.NoError(t, err)
	assertNullState(t, "cluster.snmpEnabled", mqlCluster.SnmpEnabled.State)

	mqlCluster.cacheSnmp = &clustermgmtconfig.SnmpConfig{IsEnabled: new(true)}
	enabled, err := mqlCluster.snmpEnabled()
	require.NoError(t, err)
	assert.True(t, enabled)
}
