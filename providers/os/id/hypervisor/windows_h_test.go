// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package hypervisor_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	subject "go.mondoo.com/mql/providers/os/id/hypervisor"
	"go.mondoo.com/mql/providers/os/resources/smbios"
)

// The SMBIOS-derived input has the shape windowsDetectionCommand prints, so
// mapHypervisor gives the same answer for the same machine.
func TestWindowsDetectionInfoMatchesCommandShape(t *testing.T) {
	tests := []struct {
		name    string
		info    smbios.SmBiosInfo
		command string // what windowsDetectionCommand prints on such a host
		want    string
	}{
		{
			name:    "EC2 Nitro",
			info:    smbios.SmBiosInfo{SysInfo: smbios.SysInfo{Model: "t3.large", Vendor: "Amazon EC2"}, BIOS: smbios.BiosInfo{Version: "1.0"}},
			command: "t3.large|Amazon EC2|1.0\r\n",
			want:    "AWS Nitro System",
		},
		{
			name:    "VMware",
			info:    smbios.SmBiosInfo{SysInfo: smbios.SysInfo{Model: "VMware Virtual Platform", Vendor: "VMware, Inc."}, BIOS: smbios.BiosInfo{Version: "6.00"}},
			command: "VMware Virtual Platform|VMware, Inc.|6.00\r\n",
			want:    "VMware",
		},
		{
			name:    "Hyper-V",
			info:    smbios.SmBiosInfo{SysInfo: smbios.SysInfo{Model: "Virtual Machine", Vendor: "Microsoft Corporation"}, BIOS: smbios.BiosInfo{Version: "Hyper-V UEFI Release v4.1"}},
			command: "Virtual Machine|Microsoft Corporation|Hyper-V UEFI Release v4.1\r\n",
			want:    "Hyper-V",
		},
		{
			name:    "physical",
			info:    smbios.SmBiosInfo{SysInfo: smbios.SysInfo{Model: "PowerEdge R650", Vendor: "Dell Inc."}, BIOS: smbios.BiosInfo{Version: "1.8.2"}},
			command: "PowerEdge R650|Dell Inc.|1.8.2\r\n",
			want:    "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			native := subject.WindowsDetectionInfo(&tt.info)
			assert.Equal(t, tt.command[:len(tt.command)-2], native)

			gotNative, okNative := subject.MapWindowsHypervisor(native)
			gotCommand, okCommand := subject.MapWindowsHypervisor(tt.command)
			assert.Equal(t, gotCommand, gotNative)
			assert.Equal(t, okCommand, okNative)
			assert.Equal(t, tt.want, gotNative)
		})
	}
}

// Windows has no guest check in front of the mapping, so a manufacturer that
// also sells physical computers must not make a machine a VM by itself.
func TestMapWindowsHypervisor(t *testing.T) {
	tests := []struct {
		name   string
		info   string // what windowsDetectionCommand prints
		want   string
		wantOK bool
	}{
		{
			// Measured: model and manufacturer from a scanned Surface Laptop 5,
			// Windows 11 Enterprise 25H2 build 26200, Dec 2026. Synthetic: the
			// BIOS version, which the scan did not show.
			name: "Surface Laptop 5",
			info: "Surface Laptop 5|Microsoft Corporation|1.2.3\r\n",
		},
		{
			// Synthetic: a Mac under Boot Camp; no target showed this.
			name: "Boot Camp Mac",
			info: "MacBookPro15,1|Apple Inc.|1715.60.5.0.0\r\n",
		},
		{
			// Synthetic: Google-made hardware running Windows; no target showed this.
			name: "Google hardware",
			info: "Eve|Google|Google_Eve.9584.230.0\r\n",
		},
		{
			// Same values as testdata/windows_hyper_v_smbios.toml.
			name:   "Hyper-V generation 2",
			info:   "Virtual Machine|Microsoft Corporation|Hyper-V UEFI Release v4.0",
			want:   "Hyper-V",
			wantOK: true,
		},
		{
			// Synthetic: an Azure generation 1 guest, whose BIOS version does
			// not name Hyper-V; no target showed this.
			name:   "Azure generation 1",
			info:   "Virtual Machine|Microsoft Corporation|090008\r\n",
			want:   "Hyper-V",
			wantOK: true,
		},
		{
			// Synthetic: a Windows GCE guest; no target showed this.
			name:   "Google Compute Engine",
			info:   "Google Compute Engine|Google|Google\r\n",
			want:   "Google Compute Engine",
			wantOK: true,
		},
		{
			// Synthetic: KVM guests name the hypervisor only in the manufacturer.
			name:   "QEMU",
			info:   "Standard PC (Q35 + ICH9, 2009)|QEMU|1.16.3-debian\r\n",
			want:   "QEMU",
			wantOK: true,
		},
		{
			// Synthetic: "Virtual Machine" from another manufacturer is not Hyper-V.
			name: "other virtual machine",
			info: "Virtual Machine|Contoso|1.0\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := subject.MapWindowsHypervisor(tt.info)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}
