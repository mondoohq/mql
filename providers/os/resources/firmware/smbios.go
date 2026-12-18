// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package firmware

import "strings"

const (
	// SMBIOS table types
	smbiosTypeBIOS       = 0
	smbiosTypeEndOfTable = 127
)

// parseSMBIOSBiosTable parses the raw SMBIOS firmware table and extracts
// Type 0 (BIOS Information) data. The input is the raw buffer returned by
// GetSystemFirmwareTable (Windows) with an 8-byte RawSMBIOSData header.
func parseSMBIOSBiosTable(raw []byte) *Device {
	if len(raw) < 8 {
		return nil
	}

	var dev *Device
	// Skip the 8-byte RawSMBIOSData header
	forEachSMBIOSStructure(raw[8:], func(typ byte, formatted []byte, strs []string) bool {
		if typ != smbiosTypeBIOS || len(formatted) < 0x12 {
			return true
		}
		// Type 0: BIOS Information
		// Byte 4: Vendor (string index)
		// Byte 5: BIOS Version (string index)
		// Byte 8: BIOS Release Date (string index)
		vendor := smbiosString(strs, formatted[4])
		version := smbiosString(strs, formatted[5])
		releaseDate := smbiosString(strs, formatted[8])

		if version == "" {
			return false
		}

		name := "System BIOS"
		dev = &Device{
			Name:    name,
			Version: version,
			Vendor:  vendor,
			Summary: biosSummary(releaseDate),
			Plugin:  "GetSystemFirmwareTable",
			Purl:    GeneratePurl(vendor, name, version),
		}
		return false
	})
	return dev
}

// forEachSMBIOSStructure walks the structures of an SMBIOS table, given
// without the Windows RawSMBIOSData header, and calls fn with each
// structure's type, its formatted area (header included) and its strings.
// The walk stops when fn returns false, at the end-of-table structure, or at
// a structure that does not fit the table.
func forEachSMBIOSStructure(data []byte, fn func(typ byte, formatted []byte, strs []string) bool) {
	offset := 0
	for offset < len(data)-4 {
		structType := data[offset]
		structLen := int(data[offset+1])

		if structLen < 4 || offset+structLen > len(data) {
			return
		}

		// Extract strings from the string table after the formatted area
		strs := extractSMBIOSStrings(data[offset+structLen:])
		if !fn(structType, data[offset:offset+structLen], strs) {
			return
		}
		if structType == smbiosTypeEndOfTable {
			return
		}

		// Skip to next structure: walk past formatted area + string table
		// String table ends with double null (0x00, 0x00)
		strStart := offset + structLen
		for strStart < len(data)-1 {
			if data[strStart] == 0 && data[strStart+1] == 0 {
				strStart += 2
				break
			}
			strStart++
		}
		offset = strStart
	}
}

// extractSMBIOSStrings reads null-terminated strings from the SMBIOS string
// table (which follows a structure's formatted area).
func extractSMBIOSStrings(data []byte) []string {
	var result []string
	start := 0
	for i, b := range data {
		if b == 0 {
			if i == start {
				// Double null = end of string table
				break
			}
			result = append(result, string(data[start:i]))
			start = i + 1
		}
	}
	return result
}

// smbiosString returns the 1-indexed string from the string table.
func smbiosString(strs []string, idx byte) string {
	if idx == 0 || int(idx) > len(strs) {
		return ""
	}
	return strs[idx-1]
}

// extractRevisionFromHWID extracts the REV_ value from a hardware ID string.
// Example: "PCI\VEN_8086&DEV_9BC4&REV_05" → "05"
func extractRevisionFromHWID(hwID string) string {
	upper := strings.ToUpper(hwID)
	for _, prefix := range []string{"REV_", "FW_"} {
		idx := strings.Index(upper, prefix)
		if idx < 0 {
			continue
		}
		start := idx + len(prefix)
		end := start
		for end < len(hwID) && hwID[end] != '&' && hwID[end] != '\\' {
			end++
		}
		if end > start {
			return hwID[start:end]
		}
	}
	return ""
}

// classFromHWID extracts the device class prefix from a hardware ID.
// Example: "PCI\VEN_8086&..." → "PCI"
func classFromHWID(hwID string) string {
	idx := strings.IndexByte(hwID, '\\')
	if idx > 0 {
		return hwID[:idx]
	}
	return hwID
}

// biosSummary names the release date in the summary; SMBIOS gives the BIOS
// no identifier of its own.
func biosSummary(releaseDate string) string {
	if releaseDate == "" {
		return "System BIOS/UEFI firmware"
	}
	return "System BIOS/UEFI firmware released " + releaseDate
}
