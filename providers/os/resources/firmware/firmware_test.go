// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package firmware

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseFwupd(t *testing.T) {
	f, err := os.Open("testdata/fwupd.json")
	require.NoError(t, err)
	defer f.Close()

	devices, err := ParseFwupd(f)
	require.NoError(t, err)

	// First device has no Name, so it should be skipped
	assert.Len(t, devices, 3)

	// Intel Management Engine
	ime := devices[0]
	assert.Equal(t, "Intel Management Engine", ime.Name)
	assert.Equal(t, "5fed1486be004d67ea79838d2e83aaa11bb72645", ime.DeviceId)
	assert.Equal(t, "14.1.53.1649", ime.Version)
	assert.Equal(t, "Intel Corporation", ime.Vendor)
	assert.Equal(t, "MEI:0x8086", ime.VendorId)
	assert.Equal(t, "mei", ime.Plugin)
	assert.Equal(t, "org.uefi.capsule", ime.Protocol)
	assert.Equal(t, "intel-me", ime.VersionFormat)
	assert.False(t, ime.Updatable)
	assert.Len(t, ime.Guid, 2)
	assert.Contains(t, ime.Purl, "pkg:generic/intel-corporation/intel-management-engine@14.1.53.1649")
	// No Releases key: fwupd has no metadata for the device.
	assert.NotNil(t, ime.Releases)
	assert.Empty(t, ime.Releases)

	// UEFI Device — has "updatable" flag
	uefi := devices[1]
	assert.Equal(t, "UEFI Device Firmware", uefi.Name)
	assert.True(t, uefi.Updatable)

	// Samsung SSD
	ssd := devices[2]
	assert.Equal(t, "Samsung SSD 980 PRO", ssd.Name)
	assert.Equal(t, "5B2QGXA7", ssd.Version)
	assert.Equal(t, "Samsung", ssd.Vendor)
}

// Synthetic: the Bluetooth and NVMe entries follow the shape measured on
// macOS 27.2 (TestParseSystemProfilerMeasured); the other values are invented.
func TestParseSystemProfiler(t *testing.T) {
	f, err := os.Open("testdata/system_profiler.json")
	require.NoError(t, err)
	defer f.Close()

	devices, err := ParseSystemProfiler(f)
	require.NoError(t, err)

	// Should have: Boot ROM, NVMe, USB Hub, USB YubiKey, Thunderbolt, Bluetooth, GPU
	assert.Len(t, devices, 7)

	// Boot ROM
	bootRom := devices[0]
	assert.Equal(t, "MacBook Pro Boot ROM", bootRom.Name)
	assert.Equal(t, "10151.140.19", bootRom.Version)
	assert.Equal(t, "Apple", bootRom.Vendor)
	assert.Equal(t, "SPHardwareDataType", bootRom.Plugin)

	// NVMe: the BSD device name identifies the drive, not its serial number
	nvme := devices[1]
	assert.Equal(t, "APPLE SSD AP2048Z", nvme.Name)
	assert.Equal(t, "419.120.", nvme.Version)
	assert.Equal(t, "disk0", nvme.DeviceId)

	// USB Hub
	usbHub := devices[2]
	assert.Equal(t, "USB Hub", usbHub.Name)
	assert.Equal(t, "3.00", usbHub.Version)
	assert.Equal(t, "Apple Inc.", usbHub.Vendor)

	// USB YubiKey (nested)
	yubikey := devices[3]
	assert.Equal(t, "YubiKey OTP+FIDO+CCID", yubikey.Name)
	assert.Equal(t, "5.43", yubikey.Version)
	assert.Equal(t, "Yubico", yubikey.Vendor)

	// Thunderbolt
	tb := devices[4]
	assert.Equal(t, "Thunderbolt Bus", tb.Name)
	assert.Equal(t, "65.4.0", tb.Version)

	// Bluetooth: the controller only, not the paired devices
	bt := devices[5]
	assert.Equal(t, "BCM_4387C2", bt.Name)
	assert.Equal(t, "22.1670.2.2", bt.Version)
	assert.Equal(t, "Apple", bt.Vendor)
	assert.Equal(t, "0x004C", bt.VendorId)

	// Display/GPU
	gpu := devices[6]
	assert.Equal(t, "Apple M2 Max", gpu.Name)
	assert.Equal(t, "0x0001", gpu.Version)
}

func TestParseWindowsBIOS(t *testing.T) {
	f, err := os.Open("testdata/win32_bios.json")
	require.NoError(t, err)
	defer f.Close()

	devices, err := ParseWindowsBIOS(f)
	require.NoError(t, err)
	require.Len(t, devices, 1)

	bios := devices[0]
	assert.Equal(t, "System BIOS", bios.Name)
	assert.Equal(t, "1.21.0", bios.Version)
	assert.Equal(t, "Dell Inc.", bios.Vendor)
	// The BIOS serial number is the machine's serial; it is not reported.
	assert.Empty(t, bios.DeviceId)
	assert.Equal(t, "Win32_BIOS", bios.Plugin)
}

func TestParseWindowsDiskDrive(t *testing.T) {
	f, err := os.Open("testdata/win32_diskdrive.json")
	require.NoError(t, err)
	defer f.Close()

	devices, err := ParseWindowsDiskDrive(f)
	require.NoError(t, err)
	require.Len(t, devices, 2)

	assert.Equal(t, "Samsung SSD 970 EVO Plus 1TB", devices[0].Name)
	assert.Equal(t, "2B2QEXM7", devices[0].Version)
	assert.Equal(t, "Samsung", devices[0].Vendor)
	// The PnP device ID identifies the disk, not its serial number
	assert.Equal(t, `SCSI\DISK&VEN_NVME&PROD_SAMSUNG_SSD_970\5&1A2B3C4D&0&000000`, devices[0].DeviceId)

	assert.Equal(t, "WDC WD10EZEX-00WN4A0", devices[1].Name)
	assert.Equal(t, "01.01A01", devices[1].Version)
}

func TestParseWindowsVideoController(t *testing.T) {
	f, err := os.Open("testdata/win32_videocontroller.json")
	require.NoError(t, err)
	defer f.Close()

	devices, err := ParseWindowsVideoController(f)
	require.NoError(t, err)
	require.Len(t, devices, 1)

	gpu := devices[0]
	assert.Equal(t, "NVIDIA GeForce RTX 4090", gpu.Name)
	assert.Equal(t, "31.0.15.5050", gpu.Version)
	assert.Equal(t, "NVIDIA", gpu.Vendor)
}

func TestGeneratePurl(t *testing.T) {
	tests := []struct {
		vendor  string
		name    string
		version string
		want    string
	}{
		{"Intel Corporation", "Management Engine", "14.1.53.1649", "pkg:generic/intel-corporation/management-engine@14.1.53.1649"},
		{"", "Boot ROM", "10151.140.19", "pkg:generic/boot-rom@10151.140.19"},
		{"Apple", "", "1.0", ""},
		{"", "", "", ""},
	}
	for _, tt := range tests {
		got := GeneratePurl(tt.vendor, tt.name, tt.version)
		assert.Equal(t, tt.want, got, "GeneratePurl(%q, %q, %q)", tt.vendor, tt.name, tt.version)
	}
}

// Measured: system_profiler on macOS 27.2, Apple M4 Pro, trimmed to the keys
// the parser reads and stripped of serial numbers, addresses and volumes.
// USB lists nothing and the Thunderbolt buses and the GPU carry no firmware
// version on Apple silicon, so three devices remain.
func TestParseSystemProfilerMeasured(t *testing.T) {
	f, err := os.Open("testdata/system_profiler_macos27_m4pro.json")
	require.NoError(t, err)
	defer f.Close()

	devices, err := ParseSystemProfiler(f)
	require.NoError(t, err)
	require.Len(t, devices, 3)

	assert.Equal(t, "20457.41.3", devices[0].Version)
	assert.Equal(t, "SPHardwareDataType", devices[0].Plugin)

	assert.Equal(t, "APPLE SSD AP1024Z", devices[1].Name)
	assert.Equal(t, "241.40.4", devices[1].Version)
	assert.Equal(t, "disk0", devices[1].DeviceId)

	bt := devices[2]
	assert.Equal(t, "BCM_4388C2", bt.Name)
	assert.Equal(t, "24.2.241.1923", bt.Version)
	assert.Equal(t, "Apple", bt.Vendor)
	assert.Equal(t, "0x004C", bt.VendorId)
	assert.Equal(t, "pkg:generic/apple/bcm4388c2@24.2.241.1923", bt.Purl)
}

func TestSplitVendorID(t *testing.T) {
	id, name := splitVendorID("0x004C (Apple)")
	assert.Equal(t, "0x004C", id)
	assert.Equal(t, "Apple", name)
	id, name = splitVendorID("0x05AC")
	assert.Equal(t, "0x05AC", id)
	assert.Empty(t, name)
}

// Synthetic: fwupd 2.x writes protocols and vendor IDs only as the arrays
// Protocols and VendorIds (libfwupd/fwupd-device.c, fwupd 2.0.20).
func TestParseFwupd2x(t *testing.T) {
	f, err := os.Open("testdata/fwupd_2x.json")
	require.NoError(t, err)
	defer f.Close()

	devices, err := ParseFwupd(f)
	require.NoError(t, err)
	require.Len(t, devices, 1)
	assert.Equal(t, "org.uefi.capsule", devices[0].Protocol)
	assert.Equal(t, "DMI:Example Vendor|PCI:0x8086", devices[0].VendorId)
	assert.True(t, devices[0].Updatable)
}

// Measured: fwupdmgr 2.0.20 on an Ubuntu 24.04 virtual machine, which has no
// firmware devices fwupd can manage.
func TestParseFwupdNoDevices(t *testing.T) {
	f, err := os.Open("testdata/fwupd_no_devices_2.0.20.json")
	require.NoError(t, err)
	defer f.Close()

	devices, err := ParseFwupd(f)
	require.NoError(t, err)
	assert.NotNil(t, devices)
	assert.Empty(t, devices)
}

// Measured: fwupdmgr 2.0.20 on Ubuntu 24.04 with the fwupd test device at
// 1.2.2 and the fwupd-tests and lvfs remotes offering 1.2.3 and 1.2.4.
func TestParseFwupdUpdateAvailable(t *testing.T) {
	f, err := os.Open("testdata/fwupd_update_available_2.0.20.json")
	require.NoError(t, err)
	defer f.Close()

	devices, err := ParseFwupd(f)
	require.NoError(t, err)
	require.Len(t, devices, 1)
	assert.Equal(t, "1.2.2", devices[0].Version)

	releases := devices[0].Releases
	require.Len(t, releases, 3)
	assert.Equal(t, Release{
		Name:     "FakeDevice",
		Version:  "1.2.4",
		Summary:  "Firmware for the ACME Corp Integrated Webcam",
		Vendor:   "LVFS",
		RemoteId: "lvfs",
		Created:  1705795200,
		Flags:    []string{"trusted-metadata", "is-upgrade"},
		Upgrade:  true,
	}, releases[1])
	assert.True(t, releases[0].Upgrade)
	assert.Equal(t, "1.2.3", releases[2].Version)
	assert.True(t, releases[2].Upgrade)
}

// Measured: the same host after fwupdmgr update installed 1.2.4. The
// releases of the installed version carry no direction flag, and 1.2.3 is a
// downgrade.
func TestParseFwupdUpToDate(t *testing.T) {
	f, err := os.Open("testdata/fwupd_up_to_date_2.0.20.json")
	require.NoError(t, err)
	defer f.Close()

	devices, err := ParseFwupd(f)
	require.NoError(t, err)
	require.Len(t, devices, 1)
	assert.Equal(t, "1.2.4", devices[0].Version)

	releases := devices[0].Releases
	require.Len(t, releases, 3)
	for _, r := range releases {
		assert.False(t, r.Upgrade, r.RemoteId+" "+r.Version)
	}
	assert.Equal(t, "1.2.3", releases[2].Version)
	assert.Contains(t, releases[2].Flags, "is-downgrade")
}

// Synthetic: any other error object is returned with its code, so the caller
// can classify a refusal.
func TestParseFwupdError(t *testing.T) {
	_, err := ParseFwupd(strings.NewReader(`{"Error":{"Domain":"FwupdError","Code":13,"Message":"Permission denied"}}`))
	var fwErr *FwupdError
	require.ErrorAs(t, err, &fwErr)
	assert.Equal(t, FwupdErrorPermissionDenied, fwErr.Code)

	_, err = ParseFwupd(strings.NewReader("not json"))
	require.Error(t, err)
	assert.False(t, errors.As(err, &fwErr))
}

// Synthetic: ConvertTo-Json prints nothing when a CIM query returns no
// objects.
func TestParseWindowsEmptyOutput(t *testing.T) {
	for name, parse := range map[string]func(io.Reader) ([]Device, error){
		"bios":  ParseWindowsBIOS,
		"disk":  ParseWindowsDiskDrive,
		"video": ParseWindowsVideoController,
	} {
		devices, err := parse(strings.NewReader("\r\n"))
		require.NoError(t, err, name)
		assert.Empty(t, devices, name)
	}
}
