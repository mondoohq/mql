// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package firmware

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fw_ver of a board with an Intel 600-series PCH (PCI 8086:7A68), captured by
// fwupd 2.1.1 in plugins/intel-me-pci/tests/intel-me-setup.json. The kernel
// ends every line with a newline; the capture drops the last one.
const meiFwVerCSME16 = "0:16.1.32.2473\n0:16.1.32.2473\n0:16.1.25.2035"

// fw_ver of a Haswell desktop, from a published inventory dump, where the
// third block is newer than the running firmware.
const meiFwVerME9 = "0:9.1.40.1000\n0:9.1.40.1000\n0:9.1.41.3024\n"

func TestParseMEIFwVer(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		// Measured: fwupd's capture of a CSME 16 board.
		{"three lines", meiFwVerCSME16, "16.1.32.2473"},
		// Measured: the running code is the first block, not the newer third.
		{"third block differs", meiFwVerME9, "9.1.40.1000"},
		// Synthetic: only the first block of the measured Haswell dump.
		{"one line", "0:9.1.40.1000\n", "9.1.40.1000"},
		// Synthetic: fw_ver_show prints all three blocks even when the
		// firmware was never asked (drivers/misc/mei/main.c), as zeros.
		{"never asked", "0:0.0.0.0\n0:0.0.0.0\n0:0.0.0.0\n", ""},
		// Synthetic: malformed content.
		{"empty", "", ""},
		{"no platform", "16.1.32.2473\n", ""},
		{"three parts", "0:16.1.32\n", ""},
		{"not a number", "0:16.1.x.2473\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParseMEIFwVer(tt.content)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.want != "", ok)
		})
	}
}

// meiFS returns a file system with the given mei devices, each a kind (""
// for none, as before Linux 5.8) and an fw_ver content.
func meiFS(t *testing.T, devices map[string][2]string) afero.Fs {
	fs := afero.NewMemMapFs()
	require.NoError(t, fs.MkdirAll(meiClassDir, 0o755))
	for name, d := range devices {
		dir := meiClassDir + "/" + name
		require.NoError(t, fs.MkdirAll(dir, 0o755))
		if d[0] != "" {
			require.NoError(t, afero.WriteFile(fs, dir+"/kind", []byte(d[0]+"\n"), 0o444))
		}
		require.NoError(t, afero.WriteFile(fs, dir+"/fw_ver", []byte(d[1]), 0o444))
	}
	return fs
}

func TestReadIntelMELinux(t *testing.T) {
	// Measured: fwupd's capture, see meiFwVerCSME16.
	t.Run("mei driver", func(t *testing.T) {
		me := ReadIntelMELinux(meiFS(t, map[string][2]string{"mei0": {"mei", meiFwVerCSME16}}))
		require.NotNil(t, me)
		assert.Equal(t, "Intel Management Engine", me.Name)
		assert.Equal(t, "Intel Corporation", me.Vendor)
		assert.Equal(t, "16.1.32.2473", me.Version)
		assert.Equal(t, "intel-me", me.VersionFormat)
		assert.Equal(t, "mei-sysfs", me.Plugin)
		assert.Equal(t, "pkg:generic/intel-corporation/intel-management-engine@16.1.32.2473", me.Purl)
		assert.Nil(t, me.Releases)
	})

	// Synthetic: a kernel before 5.8 has no kind attribute.
	t.Run("no kind attribute", func(t *testing.T) {
		me := ReadIntelMELinux(meiFS(t, map[string][2]string{"mei0": {"", meiFwVerME9}}))
		require.NotNil(t, me)
		assert.Equal(t, "9.1.40.1000", me.Version)
	})

	// Synthetic: a discrete GPU's graphics system controller listed before
	// the CSME; its version (the measured Haswell lines, reused) is not the
	// ME's.
	t.Run("graphics controller first", func(t *testing.T) {
		me := ReadIntelMELinux(meiFS(t, map[string][2]string{
			"mei0": {"gscfi", meiFwVerME9},
			"mei1": {"mei", meiFwVerCSME16},
		}))
		require.NotNil(t, me)
		assert.Equal(t, "16.1.32.2473", me.Version)
	})

	// Synthetic: no mei driver and no readable SMBIOS table.
	t.Run("missing", func(t *testing.T) {
		assert.Nil(t, ReadIntelMELinux(afero.NewMemMapFs()))
	})

	// Synthetic: the mei driver has no version (it never asked the
	// firmware), so the SMBIOS table answers.
	t.Run("smbios fallback", func(t *testing.T) {
		fs := meiFS(t, map[string][2]string{"mei0": {"mei", "0:0.0.0.0\n0:0.0.0.0\n0:0.0.0.0\n"}})
		require.NoError(t, afero.WriteFile(fs, dmiTablePath, smbiosTableCSME16(t), 0o400))
		me := ReadIntelMELinux(fs)
		require.NotNil(t, me)
		assert.Equal(t, "16.1.32.2473", me.Version)
		assert.Equal(t, "smbios-fvi", me.Plugin)
		assert.Equal(t, "Intel Management Engine firmware, Consumer SKU", me.Summary)
	})
}

// smbiosStructure returns one SMBIOS structure: the formatted area in hex,
// then its strings.
func smbiosStructure(t *testing.T, formatted string, strs ...string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(formatted, " ", ""))
	require.NoError(t, err)
	if len(strs) == 0 {
		return append(b, 0, 0)
	}
	for _, s := range strs {
		b = append(b, s...)
		b = append(b, 0)
	}
	return append(b, 0)
}

func smbiosTable(t *testing.T, structures ...[]byte) []byte {
	var table []byte
	for _, s := range structures {
		table = append(table, s...)
	}
	// End-of-table structure
	return append(table, smbiosStructure(t, "7f 04 ff ff")...)
}

// From fwupd's plugins/intel-me-smbios/tests/smbios-subtype-0x18.builder.json:
// the type 0xDD record of the board whose fw_ver is meiFwVerCSME16.
func smbiosTableCSME16(t *testing.T) []byte {
	return smbiosTable(t, smbiosStructure(t, "dd1a18000301000c00f41000020000000000000304100120a909",
		"Reference Code - ME", "MEBx version", "ME Firmware Version", "Consumer SKU"))
}

func TestParseSMBIOSIntelME(t *testing.T) {
	// Measured: fwupd's test record; it agrees with the fw_ver fwupd
	// captured, which suggests both come from one board.
	t.Run("type 221", func(t *testing.T) {
		version, sku, ok := ParseSMBIOSIntelME(smbiosTableCSME16(t))
		require.True(t, ok)
		assert.Equal(t, "16.1.32.2473", version)
		assert.Equal(t, "Consumer SKU", sku)
	})

	// Measured: the FVI records of a Dell XPS 15 9550 with BIOS 01.01.15,
	// from a hw-probe dump in the linuxhw/HWInfo repository. Dell uses type
	// 205; the CPU record before the ME record has the same shape.
	t.Run("type 205", func(t *testing.T) {
		table := smbiosTable(t,
			smbiosStructure(t, "cd 1a 28 f0 03 01 00 01 05 00 00 00 02 00 00 00 00 55 00 03 00 00 05 00 00 00",
				"Reference Code - CPU", "uCode Version", "TXT ACM version"),
			smbiosStructure(t, "cd 1a 29 f0 03 01 00 01 05 00 00 00 02 00 0b 00 00 05 00 03 04 0b 00 00 aa 04",
				"Reference Code - ME 11.0", "MEBx version", "ME Firmware Version", "Corporate SKU"),
		)
		version, sku, ok := ParseSMBIOSIntelME(table)
		require.True(t, ok)
		assert.Equal(t, "11.0.0.1194", version)
		assert.Equal(t, "Corporate SKU", sku)
	})

	// Measured: fwupd's smbios-subtype-0x30.builder.json, where the BIOS
	// left the version all ones.
	t.Run("unset", func(t *testing.T) {
		table := smbiosTable(t, smbiosStructure(t, "dd1a30000301000c00657000020000000000000304ffffffffff",
			"Reference Code - ME", "MEBx version", "ME Firmware Version", "Consumer SKU"))
		_, _, ok := ParseSMBIOSIntelME(table)
		assert.False(t, ok)
	})

	// Synthetic: no table, a cut-off table, and a BIOS table only.
	t.Run("absent", func(t *testing.T) {
		for _, table := range [][]byte{nil, smbiosTableCSME16(t)[:20], smbiosTable(t,
			smbiosStructure(t, "00 12 00 00 01 02 00 00 03 00 00 00 00 00 00 00 00 00", "Dell Inc.", "1.21.0", "04/19/2024"))} {
			_, _, ok := ParseSMBIOSIntelME(table)
			assert.False(t, ok)
		}
	})
}

// Synthetic bytes: the version blocks in the layout of the kernel's
// mkhi_fw_ver_block (drivers/misc/mei/bus-fixup.c), holding the versions the
// kernel printed for meiFwVerCSME16.
func TestParseMKHIFwVersion(t *testing.T) {
	resp, err := hex.DecodeString("ff820000" +
		"01001000a9092000" + // 16.1.32.2473
		"01001000a9092000" + // 16.1.32.2473
		"01001000f3071900") // 16.1.25.2035
	require.NoError(t, err)
	version, err := ParseMKHIFwVersion(resp)
	require.NoError(t, err)
	assert.Equal(t, "16.1.32.2473", version)

	// One block is enough, as for the kernel.
	version, err = ParseMKHIFwVersion(resp[:12])
	require.NoError(t, err)
	assert.Equal(t, "16.1.32.2473", version)

	// A failed request, a short answer, the answer to another command, and
	// a version of zeros.
	for name, bad := range map[string][]byte{
		"failed":  append([]byte{0xff, 0x82, 0x00, 0x8d}, resp[4:]...),
		"short":   resp[:8],
		"command": append([]byte{0xff, 0x81, 0x00, 0x00}, resp[4:]...),
		"zeros":   append([]byte{0xff, 0x82, 0x00, 0x00}, make([]byte, 8)...),
	} {
		_, err := ParseMKHIFwVersion(bad)
		assert.Error(t, err, name)
	}
}

func TestIsIntelME(t *testing.T) {
	f, err := os.Open("testdata/fwupd.json")
	require.NoError(t, err)
	defer f.Close()
	devices, err := ParseFwupd(f)
	require.NoError(t, err)
	require.Len(t, devices, 3)
	assert.True(t, IsIntelME(devices[0]))
	assert.False(t, IsIntelME(devices[1]), devices[1].Name)
	assert.False(t, IsIntelME(devices[2]), devices[2].Name)

	// Synthetic: fwupd's AMT device (plugins/intel-amt, version from its
	// test data) and the ME device of the intel_me_pci plugin (fwupd 2.1.1
	// and later), shaped as their source code sets them.
	assert.True(t, IsIntelME(Device{Name: "AMT", Plugin: "intel_amt", VersionFormat: "intel-me", Version: "11.8.93.4323"}))
	assert.True(t, IsIntelME(Device{Name: "ME", Plugin: "intel_me_pci", VersionFormat: "quad", Version: "16.1.32.2473"}))
	assert.True(t, IsIntelME(*NewIntelMEDevice("16.1.32.2473", IntelMEPluginSysfs, "")))
}

// The bytes the MEI driver expects for the MKHI client: the GUID in Windows
// memory order, as Intel's metee library passes a GUID struct.
func TestMKHIClientGUIDIsWindowsMemoryOrder(t *testing.T) {
	want, err := hex.DecodeString("15676a8ebc9a434088ef9e39c6f63e0f")
	require.NoError(t, err)
	assert.Equal(t, want, mkhiClientGUID())

	a := mkhiClientGUID()
	a[0] = 0
	assert.Equal(t, want, mkhiClientGUID(), "each call returns its own slice")
}
