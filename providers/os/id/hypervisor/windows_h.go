// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package hypervisor

import (
	"errors"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/smbios"
)

// Model + manufacturer from Win32_ComputerSystem, SMBIOS version from Win32_BIOS.
const windowsDetectionCommand = `$cs = Get-CimInstance -ClassName Win32_ComputerSystem; ` +
	`$bios = Get-CimInstance -ClassName Win32_BIOS; ` +
	`"$($cs.Model)|$($cs.Manufacturer)|$($bios.SMBIOSBIOSVersion)"`

// errNativeSmbiosUnread records, for diagnostics, an SMBIOS read that could
// not answer and left hypervisor detection to PowerShell.
var errNativeSmbiosUnread = errors.New("SMBIOS read for hypervisor detection failed")

// detectWindowsHypervisor detects the hypervisor on Windows.
func (h *hyper) detectWindowsHypervisor() (string, bool) {
	// With MONDOO_WINDOWS_NATIVE on a local connection, the three values come
	// from the SMBIOS data the provider has already read natively and memoized
	// for this connection, instead of a PowerShell process of their own.
	if shared.WindowsNative(h.connection) {
		done := shared.NativeCall("hypervisor")
		if info, ok := h.windowsSmbiosDetectionInfo(); ok {
			done(nil)
			return mapWindowsHypervisor(info)
		}
		done(errNativeSmbiosUnread)
		shared.NativeFallback("hypervisor", errNativeSmbiosUnread)
	}

	stdout, err := h.RunCommand(windowsDetectionCommand)
	if err != nil {
		log.Debug().Err(err).Msg("could not detect hypervisor")
		return "", false
	}
	return mapWindowsHypervisor(stdout)
}

// hardwareVendorKeys are the knownHypervisors keys that name a company which
// also sells physical computers. On Windows they reach mapHypervisor in the
// manufacturer field, where they say who made the machine, not that it is
// virtual: a Surface reports "Microsoft Corporation" and a Mac under Boot Camp
// "Apple Inc.". Windows has no guest check in front of the mapping, so they
// are skipped there. The guests of those vendors are still named by the model
// or the BIOS version ("Virtual Machine", "Hyper-V UEFI Release v4.1",
// "Google Compute Engine").
var hardwareVendorKeys = map[string]bool{
	"microsoft": true,
	"apple":     true,
	"google":    true,
}

// mapWindowsHypervisor maps the "model|manufacturer|bios version" string of
// windowsDetectionCommand to a hypervisor.
func mapWindowsHypervisor(info string) (string, bool) {
	model, rest, _ := strings.Cut(strings.ToLower(strings.TrimSpace(info)), "|")
	manufacturer, _, _ := strings.Cut(rest, "|")

	// Hyper-V and Azure guests of both generations. A generation 1 guest's BIOS
	// version ("090008" on Azure) does not name Hyper-V, so the model decides.
	if strings.TrimSpace(model) == "virtual machine" && strings.HasPrefix(strings.TrimSpace(manufacturer), "microsoft") {
		return knownHypervisors["hyper-v"], true
	}

	return mapHypervisorSkipping(info, hardwareVendorKeys)
}

// windowsSmbiosDetectionInfo builds the same "model|manufacturer|bios version"
// string as windowsDetectionCommand from the connection's SMBIOS data. Both read
// SMBIOS: Win32_ComputerSystem's Model and Manufacturer are the system product
// name and manufacturer of SMBIOS type 1, which the SMBIOS manager reads from
// Win32_ComputerSystemProduct (Name, Vendor); the BIOS version is
// Win32_BIOS.SMBIOSBIOSVersion in both.
func (h *hyper) windowsSmbiosDetectionInfo() (string, bool) {
	mgr, err := smbios.ResolveManager(h.connection, h.platform)
	if err != nil {
		log.Debug().Err(err).Msg("could not resolve the smbios manager for hypervisor detection")
		return "", false
	}
	info, err := mgr.Info()
	if err != nil || info == nil {
		log.Debug().Err(err).Msg("could not read smbios for hypervisor detection")
		return "", false
	}
	return windowsDetectionInfo(info), true
}

// windowsDetectionInfo is the input mapWindowsHypervisor gets from
// windowsDetectionCommand, built from SMBIOS data.
func windowsDetectionInfo(info *smbios.SmBiosInfo) string {
	return info.SysInfo.Model + "|" + info.SysInfo.Vendor + "|" + info.BIOS.Version
}
