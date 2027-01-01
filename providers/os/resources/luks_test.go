// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLuksDevicePath(t *testing.T) {
	// Measured: CentOS 6.10 (2026-12-31) and RHEL 7.9 lsblk names.
	assert.Equal(t, "/dev/loop3", luksDevicePath(blockdevice{Name: "loop3", Kname: "loop3"}))
	assert.Equal(t, "/dev/nvme3n1p1", luksDevicePath(blockdevice{Name: "/dev/nvme3n1p1"}))
	// Synthetic: LUKS on an LVM volume and on an HP Smart Array partition; no
	// target showed this.
	assert.Equal(t, "/dev/mapper/vg-data", luksDevicePath(blockdevice{Name: "vg-data", Kname: "dm-2"}))
	assert.Equal(t, "/dev/cciss/c0d0p1", luksDevicePath(blockdevice{Name: "cciss!c0d0p1", Kname: "cciss!c0d0p1"}))
}
