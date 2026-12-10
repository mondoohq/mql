// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/os/resources/firmware"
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
