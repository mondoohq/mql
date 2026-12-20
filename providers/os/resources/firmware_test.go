// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/firmware"
	"go.mondoo.com/mql/utils/syncx"
)

// Synthetic: two identical USB keys have no device ID and the same vendor,
// name and version.
func TestFirmwareDeviceIDs(t *testing.T) {
	key := firmware.Device{Vendor: "Yubico", Name: "YubiKey OTP+FIDO+CCID", Version: "5.43"}
	devices := []firmware.Device{
		key,
		{DeviceId: "disk0", Name: "APPLE SSD AP1024Z", Version: "241.40.4"},
		key,
		key,
	}
	assert.Equal(t, []string{
		"firmware.device/Yubico/YubiKey OTP+FIDO+CCID@5.43",
		"firmware.device/disk0",
		"firmware.device/Yubico/YubiKey OTP+FIDO+CCID@5.43#1",
		"firmware.device/Yubico/YubiKey OTP+FIDO+CCID@5.43#2",
	}, firmwareDeviceIDs(devices))
}

// Measured: fwupdmgr 2.0.20 on Ubuntu 24.04 with the fwupd test device and the
// fwupd-tests remote enabled, before installing the pending 1.2.4 release.
func TestFirmwareDeviceReleases(t *testing.T) {
	out, err := os.ReadFile("firmware/testdata/fwupd_update_available_2.0.20.json")
	require.NoError(t, err)
	pf := &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix", "os"}}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{fwupdDevicesCommand: {Stdout: string(out)}},
	}))
	require.NoError(t, err)
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	fw, err := CreateResource(rt, "firmware", nil)
	require.NoError(t, err)
	devices := fw.(*mqlFirmware).GetDevices()
	require.NoError(t, devices.Error)
	require.Len(t, devices.Data, 1)

	releases := devices.Data[0].(*mqlFirmwareDevice).GetReleases()
	require.NoError(t, releases.Error)
	require.Len(t, releases.Data, 3)

	lvfs := releases.Data[1].(*mqlFirmwareRelease)
	assert.Equal(t, "1.2.4", lvfs.GetVersion().Data)
	assert.Equal(t, "lvfs", lvfs.GetRemoteId().Data)
	assert.True(t, lvfs.GetUpgrade().Data)
	assert.Equal(t, time.Unix(1705795200, 0).UTC(), *lvfs.GetCreated().Data)

	// fwupd-tests offers 1.2.4 too; both keep their own resource.
	assert.Equal(t, "fwupd-tests", releases.Data[0].(*mqlFirmwareRelease).GetRemoteId().Data)
}

// Synthetic: fwupd lists the same releases in another order, and one remote
// lists a version twice.
func TestFirmwareReleaseIDs(t *testing.T) {
	a := firmware.Release{RemoteId: "lvfs", Version: "1.2.4"}
	b := firmware.Release{RemoteId: "fwupd-tests", Version: "1.2.4"}
	assert.Equal(t, []string{"dev/releases/lvfs/1.2.4", "dev/releases/fwupd-tests/1.2.4"},
		firmwareReleaseIDs("dev", []firmware.Release{a, b}))
	assert.Equal(t, []string{"dev/releases/fwupd-tests/1.2.4", "dev/releases/lvfs/1.2.4"},
		firmwareReleaseIDs("dev", []firmware.Release{b, a}))
	assert.Equal(t, []string{"dev/releases/lvfs/1.2.4", "dev/releases/lvfs/1.2.4#1"},
		firmwareReleaseIDs("dev", []firmware.Release{a, a}))
}

// Synthetic: system_profiler and the Windows sources publish no releases.
func TestFirmwareReleasesNullWithoutSource(t *testing.T) {
	r := &mqlFirmware{}
	data, err := r.toMqlReleases("firmware.device/disk0", nil)
	require.NoError(t, err)
	assert.Nil(t, data.Value)
}

// fw_ver of a board with an Intel 600-series PCH, captured by fwupd 2.1.1 in
// plugins/intel-me-pci/tests/intel-me-setup.json.
const meiFwVerCSME16 = "0:16.1.32.2473\n0:16.1.32.2473\n0:16.1.25.2035"

// firmwareDevicesOn lists the firmware devices of a mock Linux host where
// fwupdmgr answers with fwupd and mei0 reports fwVer ("" for no mei driver).
func firmwareDevicesOn(t *testing.T, fwupd *mock.Command, fwVer string) ([]any, error) {
	t.Helper()
	files := map[string]*mock.MockFileData{}
	if fwVer != "" {
		dir := mock.FileInfo{IsDir: true, Mode: os.ModeDir | 0o755}
		files["/sys/class/mei"] = &mock.MockFileData{Path: "/sys/class/mei", StatData: dir}
		files["/sys/class/mei/mei0"] = &mock.MockFileData{Path: "/sys/class/mei/mei0", StatData: dir}
		files["/sys/class/mei/mei0/kind"] = &mock.MockFileData{Path: "/sys/class/mei/mei0/kind", Content: "mei\n"}
		files["/sys/class/mei/mei0/fw_ver"] = &mock.MockFileData{Path: "/sys/class/mei/mei0/fw_ver", Content: fwVer}
	}
	pf := &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix", "os"}}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{fwupdDevicesCommand: fwupd},
		Files:    files,
	}))
	require.NoError(t, err)
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	fw, err := CreateResource(rt, "firmware", nil)
	require.NoError(t, err)
	devices := fw.(*mqlFirmware).GetDevices()
	return devices.Data, devices.Error
}

func firmwareDeviceNames(devices []any) []string {
	names := make([]string, len(devices))
	for i, d := range devices {
		names[i] = d.(*mqlFirmwareDevice).GetName().Data
	}
	return names
}

// Synthetic: a server without fwupd, whose mei driver reports the measured
// fw_ver of meiFwVerCSME16.
func TestFirmwareIntelMEWithoutFwupd(t *testing.T) {
	devices, err := firmwareDevicesOn(t, &mock.Command{ExitStatus: 127, Stderr: "sh: fwupdmgr: not found"}, meiFwVerCSME16)
	require.NoError(t, err)
	require.Len(t, devices, 1)
	me := devices[0].(*mqlFirmwareDevice)
	assert.Equal(t, "Intel Management Engine", me.GetName().Data)
	assert.Equal(t, "Intel Corporation", me.GetVendor().Data)
	assert.Equal(t, "16.1.32.2473", me.GetVersion().Data)
	assert.Equal(t, "intel-me", me.GetVersionFormat().Data)
	assert.Equal(t, "mei-sysfs", me.GetPlugin().Data)
	assert.Nil(t, me.GetReleases().Data)

	// Without the mei driver either, the missing fwupdmgr is the answer.
	_, err = firmwareDevicesOn(t, &mock.Command{ExitStatus: 127}, "")
	assert.True(t, errors.Is(err, llx.ErrNotFound), "got %v", err)
}

// Synthetic: measured fwupd output without an ME device combined with the
// measured fw_ver of meiFwVerCSME16; the two never came from one host.
func TestFirmwareIntelMEAddedToFwupd(t *testing.T) {
	out, err := os.ReadFile("firmware/testdata/fwupd_update_available_2.0.20.json")
	require.NoError(t, err)
	devices, err := firmwareDevicesOn(t, &mock.Command{Stdout: string(out)}, meiFwVerCSME16)
	require.NoError(t, err)
	assert.Equal(t, []string{"Integrated Webcam™", "Intel Management Engine"}, firmwareDeviceNames(devices))
}

// Synthetic: the ME device of the fwupd.json fixture is kept, and the mei
// driver's (the measured fw_ver of meiFwVerCSME16, another version) is not
// added next to it.
func TestFirmwareIntelMEFromFwupd(t *testing.T) {
	out, err := os.ReadFile("firmware/testdata/fwupd.json")
	require.NoError(t, err)
	devices, err := firmwareDevicesOn(t, &mock.Command{Stdout: string(out)}, meiFwVerCSME16)
	require.NoError(t, err)
	assert.Equal(t, []string{"Intel Management Engine", "UEFI Device Firmware", "Samsung SSD 980 PRO"}, firmwareDeviceNames(devices))
	me := devices[0].(*mqlFirmwareDevice)
	assert.Equal(t, "14.1.53.1649", me.GetVersion().Data)
	assert.Equal(t, "mei", me.GetPlugin().Data)
}

// fwupd's plugins/intel-me-smbios/tests/smbios-subtype-0x18.builder.json
// record and an end-of-table structure, base64-encoded as winSMBIOSCommand
// prints the table.
const winSMBIOSCSME16 = "3RoYAAMBAAwA9BAAAgAAAAAAAAMEEAEgqQlSZWZlcmVuY2UgQ29kZSAtIE1FAE1FQnggdmVyc2lvbgBNRSBGaXJtd2FyZSBWZXJzaW9uAENvbnN1bWVyIFNLVQAAfwT//wAA\r\n"

// Synthetic: a Windows host reached over WinRM, whose CIM queries return the
// synthetic BIOS fixture and no disks or video controllers.
func TestFirmwareIntelMEWindowsRemote(t *testing.T) {
	bios, err := os.ReadFile("firmware/testdata/win32_bios.json")
	require.NoError(t, err)
	list := func(smbios *mock.Command) []string {
		pf := &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}}
		conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{
			Commands: map[string]*mock.Command{
				winBIOSCommand:      {Stdout: string(bios)},
				winDiskDriveCommand: {Stdout: "\r\n"},
				winVideoCommand:     {Stdout: "\r\n"},
				winSMBIOSCommand:    smbios,
			},
		}))
		require.NoError(t, err)
		rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
		fw, err := CreateResource(rt, "firmware", nil)
		require.NoError(t, err)
		devices := fw.(*mqlFirmware).GetDevices()
		require.NoError(t, devices.Error)
		return firmwareDeviceNames(devices.Data)
	}

	assert.Equal(t, []string{"System BIOS", "Intel Management Engine"}, list(&mock.Command{Stdout: winSMBIOSCSME16}))
	// The SMBIOS table could not be read: the other devices remain.
	assert.Equal(t, []string{"System BIOS"}, list(&mock.Command{ExitStatus: 1, Stderr: "Access denied"}))
}
