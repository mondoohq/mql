// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
