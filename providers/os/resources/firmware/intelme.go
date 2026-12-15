// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package firmware

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
)

// The Intel Management Engine is reported with the name, vendor and version
// format fwupd gives the ME version, so a consumer matches one shape whatever
// the source. The version is <major>.<minor>.<hotfix>.<build>, the notation
// of Intel's security advisories ("Versions Before 16.1.38" covers 16.1.x
// below hotfix 38).
const (
	IntelMEName          = "Intel Management Engine"
	IntelMEVendor        = "Intel Corporation"
	IntelMEVersionFormat = "intel-me"
)

// Data source names for the Intel ME version, in the device's plugin field.
const (
	// IntelMEPluginSysfs is the kernel's mei driver, /sys/class/mei/mei*/fw_ver.
	IntelMEPluginSysfs = "mei-sysfs"
	// IntelMEPluginSMBIOS is the firmware version info (FVI) record the BIOS
	// writes into the SMBIOS table at boot.
	IntelMEPluginSMBIOS = "smbios-fvi"
	// IntelMEPluginMKHI is an MKHI GET_FW_VERSION request through the Windows
	// MEI driver.
	IntelMEPluginMKHI = "heci-mkhi"
)

// NewIntelMEDevice returns the Intel Management Engine device for a version
// read from source. sku is the firmware SKU an SMBIOS record names, if any.
func NewIntelMEDevice(version, source, sku string) Device {
	summary := "Intel Management Engine firmware"
	if sku != "" {
		summary += ", " + sku
	}
	return Device{
		Name:          IntelMEName,
		Version:       version,
		Vendor:        IntelMEVendor,
		Summary:       summary,
		Plugin:        source,
		VersionFormat: IntelMEVersionFormat,
		Purl:          GeneratePurl(IntelMEVendor, IntelMEName, version),
	}
}

// fwupd plugins whose device carries the ME firmware version under another
// version format: intel_me_pci and intel_me_smbios (fwupd 2.1.1 and later)
// name it "ME" in "quad" format.
var fwupdIntelMEPlugins = []string{"intel_me_pci", "intel_me_smbios"}

// IsIntelME reports whether a device carries the Intel ME firmware version.
// fwupd gives it the intel-me version format on the AMT device and on ME
// capsules, and its own name on the ME device of the intel_me plugins.
func IsIntelME(d Device) bool {
	return d.VersionFormat == IntelMEVersionFormat ||
		d.VersionFormat == "intel-me2" ||
		d.Name == IntelMEName ||
		slices.Contains(fwupdIntelMEPlugins, d.Plugin)
}

// ParseMEIFwVer returns the running firmware version from the content of a
// mei device's fw_ver attribute. The kernel prints one
// <platform>:<major>.<minor>.<hotfix>.<build> line for each of the three
// version blocks of the MKHI GET_FW_VERSION answer: the running code, the
// recovery image and the image's FITC version. Only the first is the
// firmware that runs. A block the firmware did not answer is all zeros, as
// is every block on a device whose firmware is never asked.
func ParseMEIFwVer(content string) (string, bool) {
	line, _, _ := strings.Cut(strings.TrimSpace(content), "\n")
	_, version, ok := strings.Cut(strings.TrimSpace(line), ":")
	if !ok {
		return "", false
	}
	parts := strings.Split(version, ".")
	if len(parts) != 4 {
		return "", false
	}
	zero := true
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return "", false
		}
		if n != 0 {
			zero = false
		}
	}
	if zero {
		return "", false
	}
	return version, true
}

// meiClassDir is where the kernel lists the mei devices.
const meiClassDir = "/sys/class/mei"

// dmiTablePath is the raw SMBIOS table, readable by root only.
const dmiTablePath = "/sys/firmware/dmi/tables/DMI"

// meiKindCSME reports whether a mei device kind is the CSME, TXE or ME host
// interface. Other kinds are firmware of their own, such as the graphics
// system controller (gsc, gscfi) of a discrete Intel GPU, the visual sensing
// controller (ivsc) or an IO extender (ioe). Kernels before 5.8 have no kind
// attribute; they drive no other kind either.
func meiKindCSME(kind string) bool {
	switch kind {
	case "", "mei", "itouch":
		return true
	}
	return false
}

// ReadIntelMELinux reads the Intel ME firmware version on Linux: first from
// the mei driver in sysfs, readable by any user, then from the SMBIOS table,
// readable by root only. The mei driver does not bind to the SPS firmware of
// most server chipsets, which leaves the SMBIOS table there. It returns nil
// when neither has a version.
func ReadIntelMELinux(fs afero.Fs) *Device {
	if entries, err := afero.ReadDir(fs, meiClassDir); err == nil {
		for _, e := range entries {
			dir := path.Join(meiClassDir, e.Name())
			kind, _ := afero.ReadFile(fs, path.Join(dir, "kind"))
			if !meiKindCSME(strings.TrimSpace(string(kind))) {
				continue
			}
			content, err := afero.ReadFile(fs, path.Join(dir, "fw_ver"))
			if err != nil {
				log.Debug().Err(err).Str("device", dir).Msg("mql[firmware]> could not read the mei firmware version")
				continue
			}
			if version, ok := ParseMEIFwVer(string(content)); ok {
				return new(NewIntelMEDevice(version, IntelMEPluginSysfs, ""))
			}
		}
	}

	table, err := afero.ReadFile(fs, dmiTablePath)
	if err != nil {
		log.Debug().Err(err).Msg("mql[firmware]> could not read the SMBIOS table")
		return nil
	}
	if version, sku, ok := ParseSMBIOSIntelME(table); ok {
		return new(NewIntelMEDevice(version, IntelMEPluginSMBIOS, sku))
	}
	return nil
}

// meFVIComponent is the component name of the ME firmware entry in Intel's
// firmware version info (FVI) SMBIOS record.
const meFVIComponent = "ME Firmware Version"

// fviEntrySize is the size of one FVI entry: the component name and version
// string numbers, then major, minor and hotfix bytes and a 16-bit build.
const fviEntrySize = 7

// ParseSMBIOSIntelME finds the ME firmware version in the firmware version
// info (FVI) record of an SMBIOS table, given without the 8-byte header
// Windows puts in front. The BIOS fills the record at boot with the version
// the running firmware reports. Its type is an OEM type that differs between
// vendors (221 on Intel reference boards, 205 on some Dell laptops), so a
// record is recognized by its shape: a count byte after the header, followed
// by exactly that many 7-byte entries. sku is the string the entry names next
// to the version, such as "Consumer SKU".
func ParseSMBIOSIntelME(table []byte) (version, sku string, ok bool) {
	forEachSMBIOSStructure(table, func(typ byte, formatted []byte, strs []string) bool {
		if typ < 128 || len(formatted) < 5 {
			return true
		}
		count := int(formatted[4])
		if count == 0 || len(formatted) != 5+count*fviEntrySize {
			return true
		}
		for i := range count {
			e := formatted[5+i*fviEntrySize : 5+(i+1)*fviEntrySize]
			if smbiosString(strs, e[0]) != meFVIComponent {
				continue
			}
			major, minor, hotfix := e[2], e[3], e[4]
			build := binary.LittleEndian.Uint16(e[5:7])
			// The BIOS leaves all ones when it could not ask the firmware.
			if major == 0xff && minor == 0xff && hotfix == 0xff && build == 0xffff {
				continue
			}
			if major == 0 && minor == 0 && hotfix == 0 && build == 0 {
				continue
			}
			version = fmt.Sprintf("%d.%d.%d.%d", major, minor, hotfix, build)
			sku = smbiosString(strs, e[1])
			ok = true
			return false
		}
		return true
	})
	return version, sku, ok
}

// MKHI GET_FW_VERSION, the request the Linux mei driver sends at probe
// (drivers/misc/mei/bus-fixup.c) and Intel's tools send through the Windows
// MEI driver. The header is group, command, a reserved byte and the result.
const (
	mkhiGroupGen         = 0xff
	mkhiCmdGetFwVersion  = 0x02
	mkhiResponse         = 0x80
	mkhiHeaderSize       = 4
	mkhiVersionBlockSize = 8
)

// MKHIGetFwVersionRequest is the GET_FW_VERSION request message.
var MKHIGetFwVersionRequest = []byte{mkhiGroupGen, mkhiCmdGetFwVersion, 0, 0}

// mkhiClientGUID returns the MKHI firmware client of the CSME, TXE and SPS
// (8E6A6715-9ABC-4043-88EF-9E39C6F63E0F) as IOCTL_TEEDRIVER_CONNECT_CLIENT
// takes it: a Windows GUID in memory order, Data1, Data2 and Data3
// little-endian, then Data4. Linux's mei driver names the same client
// UUID_LE(0x8e6a6715, 0x9abc, 0x4043, 0x88, 0xef, ...). The graphics system
// controller of a discrete Intel GPU has no such client, so connecting to it
// skips that device. Each call returns a new slice: the driver reads it.
func mkhiClientGUID() []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint32(b[0:4], 0x8E6A6715)
	binary.LittleEndian.PutUint16(b[4:6], 0x9ABC)
	binary.LittleEndian.PutUint16(b[6:8], 0x4043)
	copy(b[8:], []byte{0x88, 0xEF, 0x9E, 0x39, 0xC6, 0xF6, 0x3E, 0x0F})
	return b
}

// ParseMKHIFwVersion returns the running firmware version from the answer to
// a GET_FW_VERSION request. The first version block after the header is the
// running code: a 16-bit minor, the major and platform bytes, then a 16-bit
// build and a 16-bit hotfix, all little-endian.
func ParseMKHIFwVersion(resp []byte) (string, error) {
	if len(resp) < mkhiHeaderSize+mkhiVersionBlockSize {
		return "", fmt.Errorf("MKHI answer of %d bytes is too short for a version", len(resp))
	}
	if resp[0] != mkhiGroupGen || resp[1] != mkhiCmdGetFwVersion|mkhiResponse {
		return "", fmt.Errorf("MKHI answer is for group 0x%02x command 0x%02x, not GET_FW_VERSION", resp[0], resp[1])
	}
	if resp[3] != 0 {
		return "", fmt.Errorf("MKHI GET_FW_VERSION failed with result 0x%02x", resp[3])
	}
	b := resp[mkhiHeaderSize : mkhiHeaderSize+mkhiVersionBlockSize]
	minor := binary.LittleEndian.Uint16(b[0:2])
	major := b[2]
	build := binary.LittleEndian.Uint16(b[4:6])
	hotfix := binary.LittleEndian.Uint16(b[6:8])
	if major == 0 && minor == 0 && hotfix == 0 && build == 0 {
		return "", errors.New("MKHI answer holds no firmware version")
	}
	return fmt.Sprintf("%d.%d.%d.%d", major, minor, hotfix, build), nil
}
